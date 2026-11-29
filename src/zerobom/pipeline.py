"""Decoupled end-to-end orchestration pipeline shared by CLI, demos, and benchmarks."""

from __future__ import annotations

import importlib.resources
from collections.abc import Callable, Sequence
from pathlib import Path

from pydantic import ValidationError

from zerobom.backends.base import (
    BackendError,
    InventoryBackend,
    match_advisory_with_backend,
)
from zerobom.backends.local_sbom import SbomParseError, _is_path_within_root
from zerobom.backends.sbom_parser import InMemoryComponentIndex, parse_sbom_bytes
from zerobom.extract.base import ExtractionError, Extractor
from zerobom.ingest.fetcher import SafeHttpFetcher, compute_content_sha256
from zerobom.ingest.prefilter import prefilter_article
from zerobom.ingest.rss import poll_feed_items, poll_feed_items_isolated
from zerobom.ingest.state import IngestStateStore
from zerobom.models import (
    ExtractedAdvisory,
    InventoryComponent,
    MatchResult,
    OsvAdvisory,
    OsvAdvisoryInput,
    OsvAffected,
    OsvPackage,
    OsvRange,
    OsvRangeEvent,
    OsvReference,
    PackageQuery,
    PipelineOutcome,
    RawArticle,
    RoutingDecision,
    SourceFeedConfig,
    SourceTier,
    WatchItemError,
    WatchReport,
)
from zerobom.verify.osv_compiler import (
    canonicalize_url,
    compile_osv_advisory,
    parse_osv_ecosystem,
)
from zerobom.verify.purl import RegistryChecker, resolve_purl
from zerobom.verify.scorer import verify_advisory

MAX_OSV_FILE_BYTES = 10 * 1024 * 1024
MAX_OSV_FILES = 500
_VALID_OSV_REF_TYPES: frozenset[str] = frozenset(
    {
        "ADVISORY",
        "ARTICLE",
        "DETECTION",
        "DISCUSSION",
        "REPORT",
        "FIX",
        "INTRODUCED",
        "GIT",
        "PACKAGE",
        "EVIDENCE",
        "WEB",
    }
)


class _StaticExtractor:
    """Offline demo extractor returning a bundled :class:`ExtractedAdvisory`."""

    def __init__(self, advisory: ExtractedAdvisory) -> None:
        self._advisory = advisory

    @property
    def model_name(self) -> str:
        return self._advisory.extractor_model or "offline-demo-fixture"

    @property
    def prompt_version(self) -> str:
        return self._advisory.prompt_version or "v1.0"

    def extract(
        self,
        article: RawArticle,
        *,
        known_aliases: Sequence[str] = (),
    ) -> ExtractedAdvisory:
        del article, known_aliases
        return self._advisory


def _load_single_osv_input(file_path: Path, *, max_file_bytes: int) -> OsvAdvisoryInput:
    """Read, size-check, and validate a single external OSV JSON file via lenient schema."""
    try:
        size = file_path.stat().st_size
    except OSError as exc:
        raise ValueError(f"Failed to stat OSV file {file_path}: {exc}") from exc

    if size > max_file_bytes:
        raise ValueError(
            f"OSV file {file_path} exceeds maximum allowed size of {max_file_bytes} bytes."
        )

    try:
        raw_json = file_path.read_text(encoding="utf-8")
        return OsvAdvisoryInput.model_validate_json(raw_json)
    except (OSError, UnicodeDecodeError, ValidationError, ValueError, RecursionError) as exc:
        raise ValueError(f"Invalid OSV JSON in {file_path}: {exc}") from exc


def convert_external_osv(inp: OsvAdvisoryInput) -> tuple[OsvAdvisory | None, tuple[str, ...]]:
    """Convert an external :class:`OsvAdvisoryInput` into an evaluable :class:`OsvAdvisory`.

    Handles spec-optional fields (missing ``published``, ``summary``, or ``purl``), skips
    ``withdrawn`` records cleanly, and skips unsupported ``GIT`` ranges with diagnostic warnings.
    """
    if inp.withdrawn is not None:
        return (
            None,
            (f"Advisory {inp.id} was withdrawn on {inp.withdrawn.isoformat()}.",),
        )

    warnings: list[str] = []
    converted_affected: list[OsvAffected] = []

    for aff in inp.affected:
        if aff.package is None:
            continue

        resolved_purl = aff.package.purl
        if not resolved_purl:
            base_eco, _ = parse_osv_ecosystem(aff.package.ecosystem)
            purl_res = resolve_purl(aff.package.name, ecosystem=base_eco)
            if not purl_res.is_valid or purl_res.canonical_purl is None:
                warnings.append(
                    f"Skipped package {aff.package.name!r} ({aff.package.ecosystem}) in "
                    f"{inp.id}: could not derive canonical PURL."
                )
                continue
            resolved_purl = purl_res.canonical_purl

        converted_ranges: list[OsvRange] = []
        for rng in aff.ranges:
            if rng.type == "GIT":
                warnings.append(
                    f"Skipped unsupported GIT range in {inp.id} for {aff.package.name}."
                )
                continue
            strict_events = tuple(
                OsvRangeEvent(
                    introduced=ev.introduced,
                    fixed=ev.fixed,
                    last_affected=ev.last_affected,
                    limit=ev.limit,
                )
                for ev in rng.events
            )
            converted_ranges.append(OsvRange(type=rng.type, events=strict_events))

        if not converted_ranges and not aff.versions:
            continue

        db_spec = dict(aff.database_specific) if aff.database_specific is not None else None
        if aff.ecosystem_specific is not None:
            db_spec = dict(db_spec or {})
            db_spec.setdefault("ecosystem_specific", aff.ecosystem_specific)

        converted_affected.append(
            OsvAffected(
                package=OsvPackage(
                    ecosystem=aff.package.ecosystem,
                    name=aff.package.name,
                    purl=resolved_purl,
                ),
                ranges=tuple(converted_ranges),
                versions=aff.versions,
                database_specific=db_spec,
            )
        )

    if not converted_affected:
        if not warnings:
            warnings.append(f"Advisory {inp.id} contains no evaluable package ranges.")
        return None, tuple(warnings)

    refs: list[OsvReference] = []
    for ref in inp.references:
        ref_type = ref.type.strip().upper()
        normalized_type = ref_type if ref_type in _VALID_OSV_REF_TYPES else "WEB"
        refs.append(OsvReference(type=normalized_type, url=ref.url))  # type: ignore[arg-type]

    advisory = OsvAdvisory(
        schema_version=inp.schema_version,
        id=inp.id,
        modified=inp.modified,
        published=inp.published or inp.modified,
        withdrawn=inp.withdrawn,
        summary=inp.summary or inp.id,
        details=inp.details,
        aliases=inp.aliases,
        related=inp.related,
        upstream=inp.upstream,
        severity=inp.severity,
        affected=tuple(converted_affected),
        references=tuple(refs),
        database_specific=dict(inp.database_specific),
    )
    return advisory, tuple(warnings)


def load_osv_inputs(
    path: Path | str,
    *,
    max_file_bytes: int = MAX_OSV_FILE_BYTES,
    max_files: int = MAX_OSV_FILES,
) -> tuple[OsvAdvisoryInput, ...]:
    """Load and validate OSV JSON advisories using the spec-compliant lenient consumer contract.

    Args:
        path: Path to a single OSV JSON file or a directory of ``*.json`` files.
        max_file_bytes: Maximum byte size permitted per OSV JSON file.
        max_files: Maximum number of JSON files permitted in a directory scan.

    Returns:
        Tuple of validated :class:`OsvAdvisoryInput` objects.

    Raises:
        ValueError: If ``path`` is missing, exceeds limits, contains invalid OSV JSON, or
            yields zero advisories.
    """
    if max_file_bytes < 1 or max_files < 1:
        raise ValueError("max_file_bytes and max_files must be >= 1")

    target = Path(path)
    if not target.exists():
        raise ValueError(f"OSV path does not exist: {target}")

    if target.is_file():
        return (_load_single_osv_input(target, max_file_bytes=max_file_bytes),)

    if not target.is_dir():
        raise ValueError(f"Unsupported OSV path type: {target}")

    candidates = sorted(target.rglob("*.json"))
    if len(candidates) > max_files:
        raise ValueError(
            f"Directory {target} contains {len(candidates)} JSON files, "
            f"exceeding max_files={max_files}."
        )

    inputs: list[OsvAdvisoryInput] = []
    for candidate in candidates:
        # Skip symlinks and resolved paths escaping the scan root.
        if candidate.is_symlink() or not _is_path_within_root(candidate, target):
            continue
        if not candidate.is_file():
            continue
        inputs.append(_load_single_osv_input(candidate, max_file_bytes=max_file_bytes))

    if not inputs:
        raise ValueError(f"No OSV JSON files found in directory: {target}")

    return tuple(inputs)


def load_osv_advisories(
    path: Path | str,
    *,
    max_file_bytes: int = MAX_OSV_FILE_BYTES,
    max_files: int = MAX_OSV_FILES,
) -> tuple[OsvAdvisory, ...]:
    """Load, validate, and normalize OSV v1.x JSON advisories from a file or directory.

    Withdrawn or GIT-only records are omitted cleanly during conversion rather than failing
    directory scans.

    Args:
        path: Path to a single OSV JSON file or a directory of ``*.json`` files.
        max_file_bytes: Maximum byte size permitted per OSV JSON file.
        max_files: Maximum number of JSON files permitted in a directory scan.

    Returns:
        Tuple of evaluable :class:`OsvAdvisory` objects.

    Raises:
        ValueError: If ``path`` is missing, exceeds limits, contains invalid OSV JSON, or
            yields zero files.
    """
    raw_inputs = load_osv_inputs(path, max_file_bytes=max_file_bytes, max_files=max_files)
    advisories: list[OsvAdvisory] = []
    for inp in raw_inputs:
        adv, _ = convert_external_osv(inp)
        if adv is not None:
            advisories.append(adv)
    return tuple(advisories)


def process_article(
    article: RawArticle,
    *,
    extractor: Extractor,
    backend: InventoryBackend | None = None,
    registry_checker: RegistryChecker | None = None,
    state_store: IngestStateStore | None = None,
    etag: str | None = None,
    last_modified: str | None = None,
    run_prefilter: bool = True,
    query_on_triage: bool = False,
    only_vulnerable: bool = True,
    mark_seen: bool = True,
    extra_urls: Sequence[str] = (),
) -> PipelineOutcome:
    """Run an ingested :class:`RawArticle` through pre-filter, extraction, verification, and match.

    Args:
        article: Normalized article text and metadata.
        extractor: Narrow LLM (or fixture) extractor implementing :class:`Extractor`.
        backend: Optional inventory backend queried when routing passes the credibility gate.
        registry_checker: Optional upstream package registry verifier.
        state_store: Optional SQLite store updated after processing finishes.
        etag: Optional HTTP ``ETag`` validator persisted when marking ``state_store`` seen.
        last_modified: Optional HTTP ``Last-Modified`` validator persisted in ``state_store``.
        run_prefilter: Whether to gate non-vulnerability noise prior to invoking ``extractor``.
        query_on_triage: Whether ``TRIAGE`` advisories (0.50-0.74) also query ``backend``.
        only_vulnerable: Whether returned matches exclude patched/non-vulnerable versions.
        mark_seen: Whether to persist ``article`` state into ``state_store`` upon completion.
        extra_urls: Additional canonicalizable alias URLs (e.g., pre-redirect feed entry URLs)
            recorded alongside ``article.url`` when ``mark_seen`` is enabled.

    Returns:
        A :class:`PipelineOutcome` capturing every intermediate stage and inventory hits.
    """
    prefilter_res = None
    known_aliases: tuple[str, ...] = ()
    content_sha = compute_content_sha256(article.body)

    if run_prefilter:
        prefilter_res = prefilter_article(article)
        known_aliases = prefilter_res.extracted_aliases
        if not prefilter_res.passed:
            if state_store is not None and mark_seen:
                state_store.record_processed_with_outbox(
                    article.url,
                    content_sha,
                    extra_urls=extra_urls,
                    etag=etag,
                    last_modified=last_modified,
                    routing=RoutingDecision.DROP,
                )
            return PipelineOutcome(
                article=article,
                prefilter=prefilter_res,
                skipped_reason="Prefilter dropped non-vulnerability or marketing article.",
            )

    advisory = extractor.extract(article, known_aliases=known_aliases)
    credibility = verify_advisory(article, advisory, registry_checker=registry_checker)
    osv = compile_osv_advisory(advisory, credibility, article=article)

    should_query = (
        backend is not None
        and osv is not None
        and (
            credibility.routing == RoutingDecision.AUTO
            or (query_on_triage and credibility.routing == RoutingDecision.TRIAGE)
        )
    )
    matches: tuple[MatchResult, ...] = ()
    if should_query and backend is not None and osv is not None:
        matches = match_advisory_with_backend(osv, backend, only_vulnerable=only_vulnerable)

    if state_store is not None and mark_seen:
        state_store.record_processed_with_outbox(
            article.url,
            content_sha,
            extra_urls=extra_urls,
            etag=etag,
            last_modified=last_modified,
            advisory_id=osv.id if osv is not None else None,
            routing=credibility.routing,
        )

    return PipelineOutcome(
        article=article,
        prefilter=prefilter_res,
        advisory=advisory,
        credibility=credibility,
        osv=osv,
        matches=matches,
    )


def scan_osv_files(
    osv_path: Path | str,
    *,
    backend: InventoryBackend,
    only_vulnerable: bool = True,
) -> tuple[PipelineOutcome, ...]:
    """Deterministically evaluate OSV JSON advisories against an inventory backend (zero LLM).

    Args:
        osv_path: Path to an OSV JSON file or directory of OSV JSON files.
        backend: Configured :class:`InventoryBackend` to query.
        only_vulnerable: Whether to omit non-vulnerable versions from returned matches.

    Returns:
        Tuple of :class:`PipelineOutcome` entries, one per loaded OSV advisory.
    """
    inputs = load_osv_inputs(osv_path)
    outcomes: list[PipelineOutcome] = []
    for inp in inputs:
        adv, warnings = convert_external_osv(inp)
        if adv is None:
            outcomes.append(
                PipelineOutcome(
                    osv=None,
                    skipped_reason="; ".join(warnings)
                    or f"Advisory {inp.id} contains no evaluable package ranges.",
                )
            )
            continue
        outcomes.append(
            PipelineOutcome(
                osv=adv,
                matches=match_advisory_with_backend(adv, backend, only_vulnerable=only_vulnerable),
            )
        )
    return tuple(outcomes)


def check_url(
    url: str,
    *,
    fetcher: SafeHttpFetcher,
    extractor: Extractor,
    backend: InventoryBackend | None = None,
    source_name: str = "Manual URL",
    source_tier: SourceTier = SourceTier.UNKNOWN,
    registry_checker: RegistryChecker | None = None,
    state_store: IngestStateStore | None = None,
    run_prefilter: bool = True,
    query_on_triage: bool = False,
    only_vulnerable: bool = True,
) -> PipelineOutcome:
    """Fetch a single advisory URL securely and run it through the full verification pipeline.

    Args:
        url: HTTP/HTTPS URL of the security blog post.
        fetcher: SSRF-hardened :class:`SafeHttpFetcher`.
        extractor: Narrow LLM extractor.
        backend: Optional inventory backend to check against verified advisories.
        source_name: Publisher name attached to the fetched article.
        source_tier: Credibility tier weight assigned to the source.
        registry_checker: Optional upstream registry existence checker.
        state_store: Optional ingestion state store.
        run_prefilter: Whether to apply the pre-LLM keyword/regex filter.
        query_on_triage: Whether ``TRIAGE`` advisories also query ``backend``.
        only_vulnerable: Whether to return only vulnerable inventory matches.

    Returns:
        A :class:`PipelineOutcome` describing ingestion, verification, and inventory matches.
    """
    article, resp = fetcher.fetch_article(
        url,
        source_name=source_name,
        source_tier=source_tier,
    )
    if article is None:
        return PipelineOutcome(skipped_reason="Article unchanged (304 Not Modified).")

    return process_article(
        article,
        extractor=extractor,
        backend=backend,
        registry_checker=registry_checker,
        state_store=state_store,
        etag=resp.etag,
        last_modified=resp.last_modified,
        run_prefilter=run_prefilter,
        query_on_triage=query_on_triage,
        only_vulnerable=only_vulnerable,
    )


def watch_feeds(
    feeds: Sequence[SourceFeedConfig],
    *,
    fetcher: SafeHttpFetcher,
    extractor: Extractor,
    backend: InventoryBackend | None = None,
    state_store: IngestStateStore | None = None,
    registry_checker: RegistryChecker | None = None,
    run_prefilter: bool = True,
    query_on_triage: bool = False,
    only_vulnerable: bool = True,
) -> tuple[PipelineOutcome, ...]:
    """Poll allowlisted feeds and process newly discovered or edited articles end-to-end.

    Args:
        feeds: Allowlisted :class:`SourceFeedConfig` definitions.
        fetcher: SSRF-hardened :class:`SafeHttpFetcher`.
        extractor: Narrow LLM extractor.
        backend: Optional inventory backend queried on verified advisories.
        state_store: Optional SQLite state store for conditional fetch & edit detection.
        registry_checker: Optional upstream registry existence verifier.
        run_prefilter: Whether to run pre-LLM keyword/regex filtering.
        query_on_triage: Whether ``TRIAGE`` advisories also query ``backend``.
        only_vulnerable: Whether to return only vulnerable matches.

    Returns:
        Tuple of :class:`PipelineOutcome` objects for newly fetched/edited articles.
    """
    polled_items = poll_feed_items(
        feeds,
        fetcher=fetcher,
        state_store=state_store,
        mark_seen=False,
    )
    return tuple(
        process_article(
            item.article,
            extractor=extractor,
            backend=backend,
            registry_checker=registry_checker,
            state_store=state_store,
            etag=item.etag,
            last_modified=item.last_modified,
            run_prefilter=run_prefilter,
            query_on_triage=query_on_triage,
            only_vulnerable=only_vulnerable,
            extra_urls=(
                (item.source_entry_url,)
                if item.source_entry_url is not None
                and canonicalize_url(item.source_entry_url) != canonicalize_url(item.article.url)
                else ()
            ),
        )
        for item in polled_items
    )


def watch_feeds_report(
    feeds: Sequence[SourceFeedConfig],
    *,
    fetcher: SafeHttpFetcher,
    extractor: Extractor,
    backend: InventoryBackend | None = None,
    state_store: IngestStateStore | None = None,
    registry_checker: RegistryChecker | None = None,
    run_prefilter: bool = True,
    query_on_triage: bool = False,
    only_vulnerable: bool = True,
    mark_seen: bool = True,
    outcome_sink_keys: Callable[[PipelineOutcome], Sequence[str]] | None = None,
) -> WatchReport:
    """Poll allowlisted feeds with per-feed and per-article failure isolation.

    Failures in feed fetching, XML/HTML parsing, article extraction, or backend matching are
    recorded cleanly in :class:`WatchReport` without aborting remaining feeds or discarding prior
    outcomes. When ``state_store`` and ``outcome_sink_keys`` are supplied, each article's state
    and pending outbound alert deliveries are committed atomically per item.

    Args:
        feeds: Allowlisted :class:`SourceFeedConfig` definitions.
        fetcher: SSRF-hardened :class:`SafeHttpFetcher`.
        extractor: Narrow LLM extractor.
        backend: Optional inventory backend queried on verified advisories.
        state_store: Optional SQLite state store for conditional fetch & outbox persistence.
        registry_checker: Optional upstream registry existence verifier.
        run_prefilter: Whether to run pre-LLM keyword/regex filtering.
        query_on_triage: Whether ``TRIAGE`` advisories also query ``backend``.
        only_vulnerable: Whether to return only vulnerable matches.
        mark_seen: Whether to persist processed article state to ``state_store``.
        outcome_sink_keys: Optional callback returning outbox sink keys triggered by an outcome.

    Returns:
        Structured :class:`WatchReport` with per-feed status, outcomes, and isolated errors.
    """
    polled_items, feed_results, poll_errors = poll_feed_items_isolated(
        feeds,
        fetcher=fetcher,
        state_store=state_store,
        mark_seen=False,
    )
    errors: list[WatchItemError] = list(poll_errors)
    outcomes: list[PipelineOutcome] = []
    use_outbox = state_store is not None and mark_seen and outcome_sink_keys is not None

    for item in polled_items:
        extra_urls = (
            (item.source_entry_url,)
            if item.source_entry_url is not None
            and canonicalize_url(item.source_entry_url) != canonicalize_url(item.article.url)
            else ()
        )
        try:
            outcome = process_article(
                item.article,
                extractor=extractor,
                backend=backend,
                registry_checker=registry_checker,
                state_store=None if use_outbox else state_store,
                etag=item.etag,
                last_modified=item.last_modified,
                run_prefilter=run_prefilter,
                query_on_triage=query_on_triage,
                only_vulnerable=only_vulnerable,
                mark_seen=mark_seen and not use_outbox,
                extra_urls=extra_urls,
            )
        except ExtractionError as exc:
            errors.append(
                WatchItemError(
                    stage="extract",
                    source_name=item.article.source_name,
                    target=item.article.url,
                    error=str(exc),
                )
            )
            continue
        except (BackendError, SbomParseError, ValueError) as exc:
            errors.append(
                WatchItemError(
                    stage="backend",
                    source_name=item.article.source_name,
                    target=item.article.url,
                    error=str(exc),
                )
            )
            continue

        if use_outbox and state_store is not None and outcome_sink_keys is not None:
            sink_keys = tuple(outcome_sink_keys(outcome)) if outcome.osv is not None else ()
            routing = (
                RoutingDecision.DROP
                if outcome.skipped_reason is not None
                else (outcome.credibility.routing if outcome.credibility is not None else None)
            )
            state_store.record_processed_with_outbox(
                item.article.url,
                item.content_sha256,
                extra_urls=extra_urls,
                etag=item.etag,
                last_modified=item.last_modified,
                advisory_id=outcome.osv.id if outcome.osv is not None else None,
                routing=routing,
                sink_keys=sink_keys,
                outcome=outcome if sink_keys else None,
            )

        outcomes.append(outcome)

    return WatchReport(
        per_feed=feed_results,
        outcomes=tuple(outcomes),
        errors=tuple(errors),
    )


class _StaticDemoBackend:
    """Offline demo backend exposing bundled SBOM components without host filesystem path leaks."""

    name = "local_sbom"

    def __init__(self, index: InMemoryComponentIndex) -> None:
        self._index = index

    def find_components(self, queries: Sequence[PackageQuery]) -> tuple[InventoryComponent, ...]:
        """Query indexed bundled demo components cleanly."""
        return self._index.find_components(queries)


def run_offline_demo() -> PipelineOutcome:
    """Run the zero-config offline demo using wheel-bundled advisory and SBOM fixtures.

    Returns:
        A :class:`PipelineOutcome` demonstrating quote verification, generic-name blocking,
        OSV compilation, and CycloneDX upstream/PURL SBOM matching.
    """
    data_pkg = importlib.resources.files("zerobom.data")
    article_raw = data_pkg.joinpath("demo_article.json").read_text(encoding="utf-8")
    extracted_raw = data_pkg.joinpath("demo_extracted.json").read_text(encoding="utf-8")
    sbom_bytes = data_pkg.joinpath("demo_sbom.cdx.json").read_bytes()

    article = RawArticle.model_validate_json(article_raw)
    advisory = ExtractedAdvisory.model_validate_json(extracted_raw)
    extractor = _StaticExtractor(advisory)

    demo_components = parse_sbom_bytes(
        sbom_bytes,
        asset_id="demo_sbom.cdx.json",
        backend="local_sbom",
        location="demo_sbom.cdx.json",
    )
    backend = _StaticDemoBackend(InMemoryComponentIndex(demo_components))
    return process_article(
        article,
        extractor=extractor,
        backend=backend,
        run_prefilter=True,
    )
