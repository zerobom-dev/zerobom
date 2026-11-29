"""Property-based verification invariants powered by Hypothesis."""

from __future__ import annotations

from datetime import UTC, datetime

from hypothesis import given, settings
from hypothesis import strategies as st
from packaging.version import Version as PackagingVersion

from zerobom.models import (
    ExtractedAdvisory,
    ExtractedPackageClaim,
    OsvRange,
    OsvRangeEvent,
    RawArticle,
    RoutingDecision,
    SourceTier,
    VersionConstraint,
)
from zerobom.verify import (
    canonicalize_url,
    is_version_in_osv_range,
    parse_ecosystem_version,
    verify_advisory,
)

PUBLISHED_AT = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

_SAFE_TOKEN_ALPHABET = st.sampled_from(list("abcdefghijklmnopqrstuvwxyz0123456789._-"))
_SEMVER_VERSION = st.tuples(
    st.integers(min_value=1, max_value=5),
    st.integers(min_value=0, max_value=9),
    st.integers(min_value=0, max_value=9),
).map(lambda t: f"{t[0]}.{t[1]}.{t[2]}")


def _oracle_is_affected(
    events: tuple[OsvRangeEvent, ...],
    installed_str: str,
) -> bool:
    """Reference brute-force OSV timeline evaluator independent of univers Range classes."""
    installed = parse_ecosystem_version("PyPI", installed_str)
    for ev in events:
        if (
            ev.limit is not None
            and ev.limit != "*"
            and installed >= parse_ecosystem_version("PyPI", ev.limit)
        ):
            return False

    origin_events = [ev for ev in events if ev.introduced == "0"]
    timed: list[tuple[object, int, OsvRangeEvent]] = []
    for ev in events:
        if ev.limit is not None or ev.introduced == "0":
            continue
        if ev.introduced is not None:
            timed.append((parse_ecosystem_version("PyPI", ev.introduced), 0, ev))
        elif ev.last_affected is not None:
            timed.append((parse_ecosystem_version("PyPI", ev.last_affected), 1, ev))
        elif ev.fixed is not None:
            timed.append((parse_ecosystem_version("PyPI", ev.fixed), 2, ev))
    timed.sort(key=lambda item: (item[0], item[1]))  # type: ignore[arg-type]

    state = bool(origin_events)
    for ver_obj, _rank, ev in timed:
        if ev.introduced is not None and ver_obj <= installed:  # type: ignore[operator]
            state = True
        elif (
            ev.fixed is not None and ver_obj <= installed  # type: ignore[operator]
        ) or (
            ev.last_affected is not None and ver_obj < installed  # type: ignore[operator]
        ):
            state = False
    return state


@settings(max_examples=80, deadline=None)
@given(
    versions=st.lists(_SEMVER_VERSION, min_size=2, max_size=8, unique=True),
    use_origin=st.booleans(),
    use_last_affected=st.booleans(),
    limit_ver=st.one_of(st.none(), _SEMVER_VERSION),
    probe=_SEMVER_VERSION,
    data=st.data(),
)
def test_osv_range_evaluation_matches_spec_oracle_across_event_permutations(
    versions: list[str],
    use_origin: bool,
    use_last_affected: bool,
    limit_ver: str | None,
    probe: str,
    data: st.DataObject,
) -> None:
    """Sorted OSV range evaluation matches the brute-force timeline oracle for any shuffle."""
    sorted_vers = sorted(versions, key=PackagingVersion)
    events: list[OsvRangeEvent] = []
    if use_origin:
        events.append(OsvRangeEvent(introduced="0"))
        if use_last_affected:
            events.append(OsvRangeEvent(last_affected=sorted_vers[0]))
        else:
            events.append(OsvRangeEvent(fixed=sorted_vers[0]))
        idx = 1
    else:
        idx = 0

    while idx + 1 < len(sorted_vers):
        events.append(OsvRangeEvent(introduced=sorted_vers[idx]))
        close_ver = sorted_vers[idx + 1]
        if use_last_affected:
            events.append(OsvRangeEvent(last_affected=close_ver))
        else:
            events.append(OsvRangeEvent(fixed=close_ver))
        idx += 2

    if idx < len(sorted_vers):
        events.append(OsvRangeEvent(introduced=sorted_vers[idx]))

    if limit_ver is not None:
        events.append(OsvRangeEvent(limit=limit_ver))

    shuffled = data.draw(st.permutations(events))
    osv_range = OsvRange(type="ECOSYSTEM", events=tuple(shuffled))
    assert is_version_in_osv_range("PyPI", probe, osv_range) == _oracle_is_affected(
        tuple(shuffled), probe
    )


@settings(max_examples=80, deadline=None)
@given(v1=_SEMVER_VERSION, v2=_SEMVER_VERSION)
def test_pypi_univers_comparison_matches_packaging_version(v1: str, v2: str) -> None:
    """PyPI version ordering in ``univers`` agrees strictly with ``packaging.version``."""
    u1 = parse_ecosystem_version("PyPI", v1)
    u2 = parse_ecosystem_version("PyPI", v2)
    p1 = PackagingVersion(v1)
    p2 = PackagingVersion(v2)
    assert (u1 < u2) == (p1 < p2)
    assert (u1 == u2) == (p1 == p2)
    assert (u1 > u2) == (p1 > p2)


@settings(max_examples=80, deadline=None)
@given(
    host=st.text(_SAFE_TOKEN_ALPHABET, min_size=2, max_size=12),
    path=st.text(_SAFE_TOKEN_ALPHABET, min_size=1, max_size=12),
    tracking=st.sampled_from(["utm_source", "utm_medium", "fbclid", "gclid", "page"]),
    val=st.text(_SAFE_TOKEN_ALPHABET, min_size=1, max_size=8),
)
def test_canonicalize_url_is_idempotent(host: str, path: str, tracking: str, val: str) -> None:
    """Canonicalizing any URL twice always returns the exact same string."""
    url = f"HTTPS://{host}.example.org/{path}/?b=2&{tracking}={val}&a=1#frag"
    once = canonicalize_url(url)
    twice = canonicalize_url(once)
    assert once == twice


@settings(max_examples=50, deadline=None)
@given(
    fabricated_quote=st.text(
        st.sampled_from(list("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 ")),
        min_size=12,
        max_size=40,
    ).filter(lambda s: bool(s.strip()) and "requests" not in s.lower()),
)
def test_ungrounded_quote_never_produces_auto(fabricated_quote: str) -> None:
    """A quote absent from the article body must never reach RoutingDecision.AUTO."""
    article = RawArticle(
        url="https://research.example.org/advisory",
        title="Requests Vulnerability",
        body="Security advisory covering Python requests prior to 2.31.0 SSRF issue.",
        source_name="Research Lab",
        source_tier=SourceTier.TIER_1,
        published_at=PUBLISHED_AT,
    )
    extracted = ExtractedAdvisory(
        article_url=article.url,
        title=article.title,
        summary="Requests < 2.31.0",
        claims=(
            ExtractedPackageClaim(
                raw_package_name="requests",
                ecosystem="pypi",
                version_constraints=(VersionConstraint(introduced="0", fixed="2.31.0"),),
                evidence_quote=fabricated_quote,
            ),
        ),
    )
    report = verify_advisory(article, extracted)
    assert report.routing != RoutingDecision.AUTO
