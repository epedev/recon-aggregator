"""SQLite persistence for M1–M5: enum runs, probes, fingerprints, JS assets, and diffs."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import uuid
from collections.abc import Iterable, Mapping, Sequence
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from recon_aggregator.fingerprints import Match, fingerprint
from recon_aggregator.models import FilteredEnumeration, SOURCE_NAMES, SourceOutcome
from recon_aggregator.probe import ProbeResult, SkippedHost
from recon_aggregator.scope import Scope, ScopeError, normalize_candidate


logger = logging.getLogger(__name__)
_SCHEMA_VERSION = 2


class StoreError(RuntimeError):
    """Raised when the local SQLite store cannot be safely used."""


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class StoredRun:
    run_id: str
    program: str
    status: str
    started_at: str
    finished_at: str
    asset_count: int
    database_path: Path


@dataclass(frozen=True, slots=True)
class JSAssetInput:
    source_hostname: str
    js_url: str
    js_hostname: str
    in_scope: bool
    fetched: bool
    status_code: int | None = None
    sha256: str | None = None
    size_bytes: int | None = None
    error: str | None = None
    discovered_at: str = ""
    candidates: tuple[tuple[str, str, str], ...] = ()  # (kind, rule_name, match_preview)


def _get_value(value: Any, key: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(key, default)
    return getattr(value, key, default)


def _certificate_value(certificate: Any, *keys: str) -> Any:
    for key in keys:
        value = _get_value(certificate, key)
        if value is not None:
            return value
    return None


def _flatten_certificate_name(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")

    parts: list[str] = []

    def visit(item: Any) -> None:
        if isinstance(item, Mapping):
            for name, field_value in item.items():
                parts.append(f"{name}={field_value}")
            return
        if isinstance(item, (tuple, list)):
            if (
                len(item) == 2
                and isinstance(item[0], str)
                and not isinstance(item[1], (tuple, list, Mapping))
            ):
                parts.append(f"{item[0]}={item[1]}")
                return
            for child in item:
                visit(child)
            return
        parts.append(str(item))

    visit(value)
    flattened = ", ".join(part for part in parts if part)
    return flattened or None


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value)


def _outcome_row(run_id: str, outcome: ProbeResult | SkippedHost) -> tuple[Any, ...]:
    hostname = _get_value(outcome, "hostname")
    scheme = _get_value(outcome, "scheme", "https")
    probed_at = _as_text(_get_value(outcome, "probed_at")) or utc_timestamp()
    error = _get_value(outcome, "error")

    if isinstance(outcome, SkippedHost):
        return (
            run_id,
            hostname,
            scheme,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            0,
            1,
            error,
            probed_at,
        )

    certificate = _get_value(outcome, "tls_certificate")
    sans_val = _certificate_value(certificate, "sans", "subjectAltName")
    sans_text = ", ".join(str(s) for s in sans_val) if isinstance(sans_val, (list, tuple)) and sans_val else _as_text(sans_val)
    return (
        run_id,
        hostname,
        scheme,
        _get_value(outcome, "ip_address"),
        _get_value(outcome, "status"),
        _get_value(outcome, "title"),
        _get_value(outcome, "server_header"),
        _flatten_certificate_name(_certificate_value(certificate, "subject")),
        _flatten_certificate_name(_certificate_value(certificate, "issuer")),
        sans_text,
        _as_text(_certificate_value(certificate, "not_before", "notBefore")),
        _as_text(_certificate_value(certificate, "not_after", "notAfter")),
        _as_text(
            _certificate_value(
                certificate,
                "sha256_fingerprint",
                "tls_sha256_fingerprint",
                "fingerprint",
            )
        ),
        _get_value(outcome, "tls_version"),
        int(bool(_get_value(outcome, "body_truncated", False))),
        0,
        error,
        probed_at,
    )


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    program TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT 'enum' CHECK(command IN ('enum', 'probe', 'js')),
    scope_sha256 TEXT NOT NULL CHECK(length(scope_sha256) = 64),
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('completed', 'partial', 'failed')),
    source_stats TEXT NOT NULL,
    out_of_scope_observations INTEGER NOT NULL DEFAULT 0 CHECK(out_of_scope_observations >= 0),
    invalid_observations INTEGER NOT NULL DEFAULT 0 CHECK(invalid_observations >= 0)
);

CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    hostname TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    in_scope INTEGER NOT NULL CHECK(in_scope = 1),
    CHECK(length(hostname) BETWEEN 1 AND 253),
    CHECK(hostname = lower(hostname)),
    CHECK(substr(hostname, -1, 1) != '.'),
    CHECK(instr(hostname, '*') = 0)
);

CREATE TABLE IF NOT EXISTS run_assets (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    PRIMARY KEY(run_id, asset_id)
);

CREATE TABLE IF NOT EXISTS probes (
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    hostname TEXT NOT NULL,
    scheme TEXT NOT NULL CHECK(scheme IN ('http', 'https')),
    ip_address TEXT,
    status_code INTEGER,
    title TEXT,
    server_header TEXT,
    tls_subject TEXT,
    tls_issuer TEXT,
    tls_sans TEXT,
    tls_not_before TEXT,
    tls_not_after TEXT,
    tls_sha256_fingerprint TEXT,
    tls_version TEXT,
    body_truncated INTEGER NOT NULL DEFAULT 0 CHECK(body_truncated IN (0, 1)),
    skipped INTEGER NOT NULL DEFAULT 0 CHECK(skipped IN (0, 1)),
    error TEXT,
    probed_at TEXT NOT NULL,
    CHECK(length(hostname) BETWEEN 1 AND 253),
    CHECK(
        skipped = 0 OR (
            status_code IS NULL
            AND ip_address IS NULL
            AND title IS NULL
            AND server_header IS NULL
            AND tls_subject IS NULL
            AND tls_issuer IS NULL
            AND tls_sans IS NULL
            AND tls_not_before IS NULL
            AND tls_not_after IS NULL
            AND tls_sha256_fingerprint IS NULL
            AND tls_version IS NULL
            AND body_truncated = 0
        )
    )
);

CREATE TABLE IF NOT EXISTS probe_technologies (
    id INTEGER PRIMARY KEY,
    probe_id INTEGER NOT NULL REFERENCES probes(id) ON DELETE CASCADE,
    technology TEXT NOT NULL,
    version TEXT,
    evidence TEXT NOT NULL,
    CHECK(length(evidence) <= 200)
);

CREATE TABLE IF NOT EXISTS js_assets (
    id INTEGER PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    source_hostname TEXT NOT NULL,
    js_url TEXT NOT NULL,
    js_hostname TEXT NOT NULL,
    in_scope INTEGER NOT NULL CHECK(in_scope IN (0, 1)),
    fetched INTEGER NOT NULL CHECK(fetched IN (0, 1)),
    status_code INTEGER,
    sha256 TEXT,
    size_bytes INTEGER,
    error TEXT,
    discovered_at TEXT NOT NULL,
    CHECK(
        in_scope = 1 OR (
            fetched = 0
            AND status_code IS NULL
            AND sha256 IS NULL
            AND size_bytes IS NULL
        )
    )
);

CREATE TABLE IF NOT EXISTS js_candidates (
    id INTEGER PRIMARY KEY,
    js_asset_id INTEGER NOT NULL REFERENCES js_assets(id) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('secret', 'endpoint')),
    rule_name TEXT NOT NULL,
    match_preview TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0 CHECK(verified = 0)
);

CREATE INDEX IF NOT EXISTS runs_program_started_idx ON runs(program, started_at);
CREATE INDEX IF NOT EXISTS runs_program_cmd_idx ON runs(program, command, started_at);
CREATE INDEX IF NOT EXISTS run_assets_asset_idx ON run_assets(asset_id);
CREATE INDEX IF NOT EXISTS probes_run_idx ON probes(run_id);
CREATE INDEX IF NOT EXISTS probes_hostname_idx ON probes(hostname);
CREATE INDEX IF NOT EXISTS probe_tech_probe_idx ON probe_technologies(probe_id);
CREATE INDEX IF NOT EXISTS js_assets_run_idx ON js_assets(run_id);
CREATE INDEX IF NOT EXISTS js_candidates_asset_idx ON js_candidates(js_asset_id);
"""

_PROBE_INSERT_SQL = """
INSERT INTO probes (
    run_id, hostname, scheme, ip_address, status_code, title, server_header,
    tls_subject, tls_issuer, tls_sans, tls_not_before, tls_not_after,
    tls_sha256_fingerprint, tls_version, body_truncated, skipped, error, probed_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


class SQLiteStore:
    """Local SQLite store; all asset, probe, tech, and JS writes are scope-gated."""

    def __init__(self, path: str | Path):
        self.path = Path(path).expanduser()
        if str(self.path) != ":memory:":
            if self.path.exists() and self.path.is_dir():
                raise StoreError(f"database path is a directory: {self.path}")
            if self.path.is_symlink():
                raise StoreError(f"refusing to use a symlink as the database file: {self.path}")
        try:
            if str(self.path) != ":memory:":
                self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                if self.path.parent.is_symlink():
                    raise StoreError(
                        f"refusing to use a symlink as the database directory: {self.path.parent}"
                    )
                previous_umask = os.umask(0o077)
                try:
                    self._connection = sqlite3.connect(self.path, timeout=30.0)
                finally:
                    os.umask(previous_umask)
                os.chmod(self.path, 0o600)
            else:
                self._connection = sqlite3.connect(":memory:", timeout=30.0)
        except StoreError:
            raise
        except OSError as exc:
            raise StoreError(f"cannot open SQLite database {self.path}: {exc}") from exc
        except sqlite3.Error as exc:
            raise StoreError(f"cannot open SQLite database {self.path}: {exc}") from exc

        self._connection.row_factory = sqlite3.Row
        try:
            self._connection.execute("PRAGMA foreign_keys = ON")
            self._connection.execute("PRAGMA busy_timeout = 30000")
            self._connection.execute("PRAGMA synchronous = FULL")
            if str(self.path) != ":memory:":
                self._connection.execute("PRAGMA journal_mode = WAL")
            version = int(self._connection.execute("PRAGMA user_version").fetchone()[0])
            if version > _SCHEMA_VERSION:
                raise StoreError(
                    f"database schema version {version} is newer than supported version {_SCHEMA_VERSION}"
                )
            if version == 1:
                cols = {
                    row["name"]
                    for row in self._connection.execute("PRAGMA table_info(runs)").fetchall()
                }
                if cols and "command" not in cols:
                    self._connection.execute(
                        "ALTER TABLE runs ADD COLUMN command TEXT NOT NULL DEFAULT 'enum' "
                        "CHECK(command IN ('enum', 'probe', 'js'))"
                    )
            self._connection.executescript(_SCHEMA_SQL)
            self._connection.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")
        except StoreError:
            self._connection.close()
            raise
        except sqlite3.Error as exc:
            self._connection.close()
            raise StoreError(f"cannot initialize SQLite schema: {exc}") from exc

    @property
    def connection(self) -> sqlite3.Connection:
        return self._connection

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> "SQLiteStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def persist_run(
        self,
        *,
        scope: Scope,
        started_at: str,
        outcomes: tuple[SourceOutcome, ...],
        enumeration: FilteredEnumeration,
    ) -> StoredRun:
        """Revalidate every hostname, then atomically persist the enum run and assets."""
        if not scope.program:
            raise ScopeError("a validated program scope is required")

        approved: dict[str, set[str]] = {}
        for candidate in enumeration.assets:
            hostname = normalize_candidate(candidate.hostname)
            if hostname is None or not scope.allows(hostname):
                raise ScopeError("SQLite persistence gate rejected a non-scope hostname")
            if not candidate.sources:
                raise StoreError(f"asset has no source provenance: {hostname}")
            sources = set(candidate.sources)
            if any(source not in SOURCE_NAMES for source in sources):
                raise StoreError(f"asset has an unrecognized source: {hostname}")
            approved.setdefault(hostname, set()).update(sources)

        for outcome in outcomes:
            if outcome.name not in SOURCE_NAMES:
                raise StoreError(f"run includes an unrecognized source: {outcome.name}")

        run_id = str(uuid.uuid4())
        finished_at = utc_timestamp()
        succeeded = any(outcome.succeeded for outcome in outcomes)
        has_issues = any(outcome.errors or outcome.warnings for outcome in outcomes)
        status = "failed" if not succeeded else ("partial" if has_issues else "completed")
        source_stats = [
            {
                "name": outcome.name,
                "requests_succeeded": outcome.requests_succeeded,
                "observations": outcome.observations,
                "out_of_scope_observations": outcome.out_of_scope_observations,
                "invalid_observations": outcome.invalid_observations,
                "errors": list(outcome.errors),
                "warnings": list(outcome.warnings),
            }
            for outcome in outcomes
        ]

        try:
            with self._connection:
                self._connection.execute(
                    """
                    INSERT INTO runs (
                        id, program, command, scope_sha256, started_at, finished_at, status,
                        source_stats, out_of_scope_observations, invalid_observations
                    ) VALUES (?, ?, 'enum', ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        run_id,
                        scope.program,
                        scope.sha256,
                        started_at,
                        finished_at,
                        status,
                        json.dumps(source_stats, sort_keys=True, separators=(",", ":")),
                        enumeration.out_of_scope_observations,
                        enumeration.invalid_observations,
                    ),
                )

                for hostname, source_set in sorted(approved.items()):
                    sources = sorted(source_set)
                    source_json = json.dumps(sources, separators=(",", ":"))
                    row = self._connection.execute(
                        "SELECT id, source FROM assets WHERE hostname = ?", (hostname,)
                    ).fetchone()
                    if row is None:
                        cursor = self._connection.execute(
                            """
                            INSERT INTO assets (hostname, source, first_seen, last_seen, in_scope)
                            VALUES (?, ?, ?, ?, 1)
                            """,
                            (hostname, source_json, finished_at, finished_at),
                        )
                        asset_id = int(cursor.lastrowid)
                    else:
                        asset_id = int(row["id"])
                        try:
                            previous_sources = json.loads(row["source"])
                        except (json.JSONDecodeError, TypeError):
                            previous_sources = []
                        all_sources = set(previous_sources) if isinstance(previous_sources, list) else set()
                        all_sources.update(sources)
                        self._connection.execute(
                            """
                            UPDATE assets
                            SET source = ?, last_seen = ?, in_scope = 1
                            WHERE id = ?
                            """,
                            (
                                json.dumps(sorted(all_sources), separators=(",", ":")),
                                finished_at,
                                asset_id,
                            ),
                        )
                    self._connection.execute(
                        "INSERT INTO run_assets (run_id, asset_id, source) VALUES (?, ?, ?)",
                        (run_id, asset_id, source_json),
                    )
        except sqlite3.Error as exc:
            raise StoreError(f"SQLite transaction failed; no partial run was committed: {exc}") from exc

        return StoredRun(
            run_id=run_id,
            program=scope.program,
            status=status,
            started_at=started_at,
            finished_at=finished_at,
            asset_count=len(approved),
            database_path=self.path,
        )

    def create_command_run(
        self,
        scope: Scope,
        *,
        command: str,
        status: str = "completed",
        started_at: str | None = None,
    ) -> str:
        """Create a 'probe' or 'js' run row and return its run_id."""
        if command not in ("probe", "js"):
            raise ValueError("command must be 'probe' or 'js'")
        run_id = str(uuid.uuid4())
        ts = started_at or utc_timestamp()
        with self._connection:
            self._connection.execute(
                """
                INSERT INTO runs (
                    id, program, command, scope_sha256, started_at, finished_at, status,
                    source_stats, out_of_scope_observations, invalid_observations
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '[]', 0, 0)
                """,
                (run_id, scope.program, command, scope.sha256, ts, utc_timestamp(), status),
            )
        return run_id

    def latest_enum_run_id(self, program: str) -> str | None:
        row = self._connection.execute(
            """
            SELECT id
            FROM runs
            WHERE program = ? AND command = 'enum'
            ORDER BY started_at DESC, rowid DESC
            LIMIT 1
            """,
            (program,),
        ).fetchone()
        return str(row["id"]) if row is not None else None

    def latest_enum_hosts(self, program: str, run_id: str | None = None) -> list[str]:
        selected_run_id = run_id or self.latest_enum_run_id(program)
        if selected_run_id is None:
            return []
        rows = self._connection.execute(
            """
            SELECT DISTINCT a.hostname
            FROM assets AS a
            JOIN run_assets AS ra ON ra.asset_id = a.id
            JOIN runs AS r ON r.id = ra.run_id
            WHERE r.program = ?
              AND r.command = 'enum'
              AND r.id = ?
              AND a.in_scope = 1
            ORDER BY a.hostname
            """,
            (program, selected_run_id),
        ).fetchall()
        return [str(row["hostname"]) for row in rows]

    def persist_probes(
        self,
        run_id: str,
        outcomes: Iterable[ProbeResult | SkippedHost],
        *,
        auto_fingerprint: bool = True,
    ) -> int:
        """Persist each probe outcome + its passive tech matches in a per-row savepoint."""
        inserted = 0
        with self._connection:
            for index, outcome in enumerate(outcomes):
                savepoint = f"persist_probe_{index}"
                self._connection.execute(f"SAVEPOINT {savepoint}")
                try:
                    row = _outcome_row(run_id, outcome)
                    cursor = self._connection.execute(_PROBE_INSERT_SQL, row)
                    probe_id = int(cursor.lastrowid)

                    if auto_fingerprint and isinstance(outcome, ProbeResult) and outcome.error is None:
                        matches: Sequence[Match] = fingerprint(outcome)
                        for match in matches:
                            self._connection.execute(
                                """
                                INSERT INTO probe_technologies (probe_id, technology, version, evidence)
                                VALUES (?, ?, ?, ?)
                                """,
                                (probe_id, match.technology, match.version, match.evidence),
                            )
                    self._connection.execute(f"RELEASE SAVEPOINT {savepoint}")
                    inserted += 1
                except Exception as exc:
                    try:
                        self._connection.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    except sqlite3.Error:
                        pass
                    try:
                        self._connection.execute(f"RELEASE SAVEPOINT {savepoint}")
                    except sqlite3.Error:
                        pass
                    logger.warning(
                        "Could not persist probe outcome %d (%s); continuing",
                        index,
                        type(exc).__name__,
                    )
        return inserted

    def persist_js_assets(self, run_id: str, records: Iterable[JSAssetInput]) -> int:
        """Persist JS discovery records and unverified candidates in per-row savepoints."""
        inserted = 0
        with self._connection:
            for index, rec in enumerate(records):
                savepoint = f"persist_js_{index}"
                self._connection.execute(f"SAVEPOINT {savepoint}")
                try:
                    ts = rec.discovered_at or utc_timestamp()
                    cursor = self._connection.execute(
                        """
                        INSERT INTO js_assets (
                            run_id, source_hostname, js_url, js_hostname,
                            in_scope, fetched, status_code, sha256, size_bytes, error, discovered_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            run_id,
                            rec.source_hostname,
                            rec.js_url,
                            rec.js_hostname,
                            int(rec.in_scope),
                            int(rec.fetched),
                            rec.status_code,
                            rec.sha256,
                            rec.size_bytes,
                            rec.error,
                            ts,
                        ),
                    )
                    js_asset_id = int(cursor.lastrowid)
                    for kind, rule_name, preview in rec.candidates:
                        self._connection.execute(
                            """
                            INSERT INTO js_candidates (js_asset_id, kind, rule_name, match_preview, verified)
                            VALUES (?, ?, ?, ?, 0)
                            """,
                            (js_asset_id, kind, rule_name, preview),
                        )
                    self._connection.execute(f"RELEASE SAVEPOINT {savepoint}")
                    inserted += 1
                except Exception as exc:
                    try:
                        self._connection.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    except sqlite3.Error:
                        pass
                    try:
                        self._connection.execute(f"RELEASE SAVEPOINT {savepoint}")
                    except sqlite3.Error:
                        pass
                    logger.warning(
                        "Could not persist JS asset %d (%s); continuing",
                        index,
                        type(exc).__name__,
                    )
        return inserted

    def list_assets(self, *, program: str | None = None) -> tuple[sqlite3.Row, ...]:
        """Return currently indexed assets; intended for tests and local review."""
        query = """
            SELECT DISTINCT assets.id, assets.hostname, assets.source, assets.first_seen,
                   assets.last_seen, assets.in_scope
            FROM assets
        """
        params: tuple[object, ...] = ()
        if program is not None:
            query += (
                " JOIN run_assets ON run_assets.asset_id = assets.id"
                " JOIN runs ON runs.id = run_assets.run_id WHERE runs.program = ?"
            )
            params = (program,)
        query += " ORDER BY assets.hostname"
        return tuple(self._connection.execute(query, params).fetchall())
