"""The mandatory scope gate between source responses and all later stages."""

from __future__ import annotations

from collections import defaultdict

from recon_aggregator.models import AssetCandidate, FilteredEnumeration, SOURCE_NAMES, SourceOutcome
from recon_aggregator.scope import Scope, normalize_candidate


def filter_source_outcomes(scope: Scope, outcomes: tuple[SourceOutcome, ...]) -> FilteredEnumeration:
    """Allowlist each raw source value before merging, deduplication, or storage."""
    allowed_sources = set(SOURCE_NAMES)
    sources_by_hostname: dict[str, set[str]] = defaultdict(set)
    out_of_scope_observations = sum(outcome.out_of_scope_observations for outcome in outcomes)
    invalid_observations = sum(outcome.invalid_observations for outcome in outcomes)

    for outcome in outcomes:
        if outcome.name not in allowed_sources:
            raise ValueError(f"unrecognized source result: {outcome.name!r}")
        for raw_hostname in outcome.candidates:
            hostname = normalize_candidate(raw_hostname)
            if hostname is None:
                invalid_observations += 1
                continue
            # Critical ordering: no out-of-scope candidate enters the dedupe map.
            if not scope.allows(hostname):
                out_of_scope_observations += 1
                continue
            sources_by_hostname[hostname].add(outcome.name)

    assets = tuple(
        AssetCandidate(hostname=hostname, sources=tuple(sorted(source_names)))
        for hostname, source_names in sorted(sources_by_hostname.items())
    )
    return FilteredEnumeration(
        assets=assets,
        out_of_scope_observations=out_of_scope_observations,
        invalid_observations=invalid_observations,
    )
