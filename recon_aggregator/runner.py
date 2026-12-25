"""M1 orchestration: fixed passive sources -> scope gate -> SQLite snapshot."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import httpx

from recon_aggregator.filtering import filter_source_outcomes
from recon_aggregator.models import SOURCE_NAMES, FilteredEnumeration, SourceOutcome
from recon_aggregator.scope import Scope
from recon_aggregator.sources import collect_passive_sources
from recon_aggregator.store import SQLiteStore, StoredRun, utc_timestamp


@dataclass(frozen=True, slots=True)
class EnumerationRun:
    stored: StoredRun
    outcomes: tuple[SourceOutcome, ...]
    enumeration: FilteredEnumeration


async def enumerate_scope(
    scope: Scope,
    *,
    database_path: str | Path,
    source_names: tuple[str, ...] = SOURCE_NAMES,
    timeout_seconds: float = 25.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> EnumerationRun:
    """Enumerate a parsed scope and persist only the scope-filtered result."""
    started_at = utc_timestamp()
    outcomes = await collect_passive_sources(
        scope,
        source_names=source_names,
        timeout_seconds=timeout_seconds,
        transport=transport,
    )
    enumeration = filter_source_outcomes(scope, outcomes)
    with SQLiteStore(database_path) as store:
        stored = store.persist_run(
            scope=scope,
            started_at=started_at,
            outcomes=outcomes,
            enumeration=enumeration,
        )
    return EnumerationRun(stored=stored, outcomes=outcomes, enumeration=enumeration)
