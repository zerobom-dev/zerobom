"""Parameterized SQLite state store for ingestion deduplication, migrations, and alert outbox."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from zerobom.models import (
    ArticleStateRecord,
    DeliveryOutboxRecord,
    PipelineOutcome,
    RoutingDecision,
)
from zerobom.verify.osv_compiler import canonicalize_url

CURRENT_SCHEMA_VERSION = 2


def _harden_sqlite_permissions(db_path: Path) -> None:
    """Restrict SQLite database and journal files to owner read/write (0o600) on POSIX."""
    if os.name != "posix":
        return
    for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        if candidate.exists():
            candidate.chmod(0o600)


def _sanitize_error_summary(error: str, *, max_length: int = 500) -> str:
    """Strip control characters and bound persisted delivery error strings."""
    cleaned = "".join(
        ch if (ch == " " or (ord(ch) >= 32 and ord(ch) != 127)) else " " for ch in error
    ).strip()
    return cleaned[:max_length]


class IngestStateStore:
    """SQLite-backed state tracking canonical article hashes, cache validators, and alert outbox.

    Unlike naive URL-only deduplication, storing ``content_sha256`` alongside ``ETag`` and
    ``Last-Modified`` headers allows ``zerobom watch`` to skip unchanged articles cheaply via
    HTTP ``304`` while automatically re-processing live advisories that receive post-publish
    edits (such as newly added fixed versions). Schema version ``2`` adds an at-least-once
    ``delivery_outbox`` table so transient sink outages never drop alerts.
    """

    def __init__(self, db_path: Path | str) -> None:
        """Initialize the SQLite ingestion state store and ensure schema existence.

        Args:
            db_path: Path to the SQLite database file (parent directories created if needed).
        """
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._db_path)

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            with conn:
                version_row = conn.execute("PRAGMA user_version").fetchone()
                version = int(version_row[0]) if version_row is not None else 0
                if version < 1:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS article_state (
                            canonical_url TEXT PRIMARY KEY,
                            content_sha256 TEXT NOT NULL,
                            etag TEXT,
                            last_modified TEXT,
                            last_seen_at TEXT NOT NULL,
                            advisory_id TEXT,
                            routing TEXT
                        )
                        """
                    )
                    conn.execute("PRAGMA user_version = 1")
                if version < 2:
                    conn.execute(
                        """
                        CREATE TABLE IF NOT EXISTS delivery_outbox (
                            advisory_id TEXT NOT NULL,
                            content_sha256 TEXT NOT NULL,
                            sink_key TEXT NOT NULL,
                            outcome_json TEXT NOT NULL,
                            status TEXT NOT NULL DEFAULT 'pending',
                            attempts INTEGER NOT NULL DEFAULT 0,
                            last_error TEXT,
                            created_at TEXT NOT NULL,
                            delivered_at TEXT,
                            PRIMARY KEY (advisory_id, content_sha256, sink_key)
                        )
                        """
                    )
                    conn.execute(
                        """
                        CREATE INDEX IF NOT EXISTS idx_delivery_outbox_status_created
                        ON delivery_outbox (status, created_at)
                        """
                    )
                    conn.execute(f"PRAGMA user_version = {CURRENT_SCHEMA_VERSION}")
        finally:
            conn.close()
        _harden_sqlite_permissions(self._db_path)

    def schema_version(self) -> int:
        """Return the current SQLite ``PRAGMA user_version`` integer."""
        conn = self._connect()
        try:
            row = conn.execute("PRAGMA user_version").fetchone()
            return int(row[0]) if row is not None else 0
        finally:
            conn.close()

    def get(self, url: str) -> ArticleStateRecord | None:
        """Retrieve the persisted :class:`ArticleStateRecord` for a URL, if recorded."""
        canonical = canonicalize_url(url)
        conn = self._connect()
        try:
            # Parameterized SQL (?) prevents injection regardless of URL query strings.
            row = conn.execute(
                """
                SELECT canonical_url, content_sha256, etag, last_modified,
                       last_seen_at, advisory_id, routing
                FROM article_state
                WHERE canonical_url = ?
                """,
                (canonical,),
            ).fetchone()
            if row is None:
                return None

            raw_routing = row[6]
            routing = RoutingDecision(str(raw_routing)) if raw_routing is not None else None
            return ArticleStateRecord(
                canonical_url=str(row[0]),
                content_sha256=str(row[1]),
                etag=str(row[2]) if row[2] is not None else None,
                last_modified=str(row[3]) if row[3] is not None else None,
                last_seen_at=datetime.fromisoformat(str(row[4])),
                advisory_id=str(row[5]) if row[5] is not None else None,
                routing=routing,
            )
        finally:
            conn.close()

    def has_changed(self, url: str, content_sha256: str) -> bool:
        """Return True if ``url`` is unseen or its normalized ``content_sha256`` changed."""
        existing = self.get(url)
        if existing is None:
            return True
        return existing.content_sha256 != content_sha256.strip().lower()

    def conditional_headers(self, url: str) -> dict[str, str]:
        """Build HTTP conditional request headers from persisted ``ETag`` / ``Last-Modified``."""
        existing = self.get(url)
        if existing is None:
            return {}
        headers: dict[str, str] = {}
        if existing.etag:
            headers["If-None-Match"] = existing.etag
        if existing.last_modified:
            headers["If-Modified-Since"] = existing.last_modified
        return headers

    def upsert(self, record: ArticleStateRecord) -> None:
        """Insert or update an :class:`ArticleStateRecord` using parameterized SQL."""
        canonical = canonicalize_url(record.canonical_url)
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    INSERT INTO article_state (
                        canonical_url, content_sha256, etag, last_modified,
                        last_seen_at, advisory_id, routing
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(canonical_url) DO UPDATE SET
                        content_sha256 = excluded.content_sha256,
                        etag = COALESCE(excluded.etag, article_state.etag),
                        last_modified = COALESCE(
                            excluded.last_modified, article_state.last_modified
                        ),
                        last_seen_at = excluded.last_seen_at,
                        advisory_id = COALESCE(excluded.advisory_id, article_state.advisory_id),
                        routing = COALESCE(excluded.routing, article_state.routing)
                    """,
                    (
                        canonical,
                        record.content_sha256,
                        record.etag,
                        record.last_modified,
                        record.last_seen_at.isoformat(),
                        record.advisory_id,
                        record.routing.value if record.routing is not None else None,
                    ),
                )
        finally:
            conn.close()

    def mark_seen(
        self,
        url: str,
        content_sha256: str,
        *,
        etag: str | None = None,
        last_modified: str | None = None,
        advisory_id: str | None = None,
        routing: RoutingDecision | None = None,
        seen_at: datetime | None = None,
    ) -> ArticleStateRecord:
        """Convenience wrapper to build and persist an :class:`ArticleStateRecord`."""
        record = ArticleStateRecord(
            canonical_url=canonicalize_url(url),
            content_sha256=content_sha256,
            etag=etag,
            last_modified=last_modified,
            last_seen_at=seen_at or datetime.now(UTC),
            advisory_id=advisory_id,
            routing=routing,
        )
        self.upsert(record)
        return record

    def count(self) -> int:
        """Return total number of tracked canonical article URLs."""
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) FROM article_state").fetchone()
            return int(row[0]) if row is not None else 0
        finally:
            conn.close()

    @staticmethod
    def _upsert_article_row(conn: sqlite3.Connection, record: ArticleStateRecord) -> None:
        canonical = canonicalize_url(record.canonical_url)
        conn.execute(
            """
            INSERT INTO article_state (
                canonical_url, content_sha256, etag, last_modified,
                last_seen_at, advisory_id, routing
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(canonical_url) DO UPDATE SET
                content_sha256 = excluded.content_sha256,
                etag = COALESCE(excluded.etag, article_state.etag),
                last_modified = COALESCE(
                    excluded.last_modified, article_state.last_modified
                ),
                last_seen_at = excluded.last_seen_at,
                advisory_id = COALESCE(excluded.advisory_id, article_state.advisory_id),
                routing = COALESCE(excluded.routing, article_state.routing)
            """,
            (
                canonical,
                record.content_sha256,
                record.etag,
                record.last_modified,
                record.last_seen_at.isoformat(),
                record.advisory_id,
                record.routing.value if record.routing is not None else None,
            ),
        )

    @staticmethod
    def _insert_outbox_row(
        conn: sqlite3.Connection,
        *,
        advisory_id: str,
        content_sha256: str,
        sink_key: str,
        outcome_json: str,
        created_at: datetime,
    ) -> None:
        conn.execute(
            """
            INSERT INTO delivery_outbox (
                advisory_id, content_sha256, sink_key, outcome_json,
                status, attempts, last_error, created_at, delivered_at
            )
            VALUES (?, ?, ?, ?, 'pending', 0, NULL, ?, NULL)
            ON CONFLICT(advisory_id, content_sha256, sink_key) DO NOTHING
            """,
            (
                advisory_id,
                content_sha256.strip().lower(),
                sink_key,
                outcome_json,
                created_at.isoformat(),
            ),
        )

    def enqueue_delivery(
        self,
        advisory_id: str,
        content_sha256: str,
        sink_key: str,
        outcome: PipelineOutcome,
        *,
        created_at: datetime | None = None,
    ) -> None:
        """Persist an idempotent pending outbound alert record for at-least-once delivery."""
        now = created_at or datetime.now(UTC)
        outcome_json = outcome.model_dump_json()
        conn = self._connect()
        try:
            with conn:
                self._insert_outbox_row(
                    conn,
                    advisory_id=advisory_id,
                    content_sha256=content_sha256,
                    sink_key=sink_key,
                    outcome_json=outcome_json,
                    created_at=now,
                )
        finally:
            conn.close()

    def record_processed_with_outbox(
        self,
        url: str,
        content_sha256: str,
        *,
        extra_urls: Sequence[str] = (),
        etag: str | None = None,
        last_modified: str | None = None,
        advisory_id: str | None = None,
        routing: RoutingDecision | None = None,
        sink_keys: Sequence[str] = (),
        outcome: PipelineOutcome | None = None,
        seen_at: datetime | None = None,
    ) -> ArticleStateRecord:
        """Atomically persist article state (including redirects) and enqueue pending sink rows."""
        now = seen_at or datetime.now(UTC)
        primary_canonical = canonicalize_url(url)
        primary_record = ArticleStateRecord(
            canonical_url=primary_canonical,
            content_sha256=content_sha256,
            etag=etag,
            last_modified=last_modified,
            last_seen_at=now,
            advisory_id=advisory_id,
            routing=routing,
        )
        seen_urls: set[str] = {primary_canonical}
        records: list[ArticleStateRecord] = [primary_record]
        for raw_extra in extra_urls:
            canon_extra = canonicalize_url(raw_extra)
            if canon_extra in seen_urls:
                continue
            seen_urls.add(canon_extra)
            records.append(
                ArticleStateRecord(
                    canonical_url=canon_extra,
                    content_sha256=content_sha256,
                    etag=etag,
                    last_modified=last_modified,
                    last_seen_at=now,
                    advisory_id=advisory_id,
                    routing=routing,
                )
            )

        outcome_json = (
            outcome.model_dump_json()
            if (advisory_id is not None and outcome is not None and sink_keys)
            else None
        )
        conn = self._connect()
        try:
            with conn:
                for rec in records:
                    self._upsert_article_row(conn, rec)
                if advisory_id is not None and outcome_json is not None:
                    for sink_key in dict.fromkeys(sink_keys):
                        self._insert_outbox_row(
                            conn,
                            advisory_id=advisory_id,
                            content_sha256=content_sha256,
                            sink_key=sink_key,
                            outcome_json=outcome_json,
                            created_at=now,
                        )
        finally:
            conn.close()
        return primary_record

    def pending_deliveries(
        self,
        *,
        sink_key: str | None = None,
        limit: int = 200,
    ) -> tuple[DeliveryOutboxRecord, ...]:
        """Return undelivered (``pending`` or ``failed``) outbox items ordered oldest first."""
        if limit < 1:
            raise ValueError("limit must be >= 1")
        conn = self._connect()
        try:
            if sink_key is not None:
                rows = conn.execute(
                    """
                    SELECT advisory_id, content_sha256, sink_key, outcome_json, status,
                           attempts, last_error, created_at, delivered_at
                    FROM delivery_outbox
                    WHERE status IN ('pending', 'failed') AND sink_key = ?
                    ORDER BY created_at ASC
                    LIMIT ?
                    """,
                    (sink_key, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT advisory_id, content_sha256, sink_key, outcome_json, status,
                           attempts, last_error, created_at, delivered_at
                    FROM delivery_outbox
                    WHERE status IN ('pending', 'failed')
                    ORDER BY created_at ASC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            records: list[DeliveryOutboxRecord] = []
            for row in rows:
                records.append(
                    DeliveryOutboxRecord(
                        advisory_id=str(row[0]),
                        content_sha256=str(row[1]),
                        sink_key=str(row[2]),
                        outcome_json=str(row[3]),
                        status=row[4],
                        attempts=int(row[5]),
                        last_error=str(row[6]) if row[6] is not None else None,
                        created_at=datetime.fromisoformat(str(row[7])),
                        delivered_at=(
                            datetime.fromisoformat(str(row[8])) if row[8] is not None else None
                        ),
                    )
                )
            return tuple(records)
        finally:
            conn.close()

    def mark_delivered(
        self,
        advisory_id: str,
        content_sha256: str,
        sink_key: str,
        *,
        delivered_at: datetime | None = None,
    ) -> None:
        """Mark an outbox alert delivery acknowledged by its target sink."""
        ts = (delivered_at or datetime.now(UTC)).isoformat()
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    UPDATE delivery_outbox
                    SET status = 'delivered',
                        attempts = attempts + 1,
                        last_error = NULL,
                        delivered_at = ?
                    WHERE advisory_id = ? AND content_sha256 = ? AND sink_key = ?
                    """,
                    (ts, advisory_id, content_sha256.strip().lower(), sink_key),
                )
        finally:
            conn.close()

    def mark_delivery_failed(
        self,
        advisory_id: str,
        content_sha256: str,
        sink_key: str,
        error: str,
    ) -> None:
        """Record a transient sink delivery failure so subsequent runs retry automatically."""
        clean_err = _sanitize_error_summary(error)
        conn = self._connect()
        try:
            with conn:
                conn.execute(
                    """
                    UPDATE delivery_outbox
                    SET status = 'failed',
                        attempts = attempts + 1,
                        last_error = ?
                    WHERE advisory_id = ? AND content_sha256 = ? AND sink_key = ?
                    """,
                    (clean_err, advisory_id, content_sha256.strip().lower(), sink_key),
                )
        finally:
            conn.close()
