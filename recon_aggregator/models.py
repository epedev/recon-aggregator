"""Small shared data models for passive source results and filtered assets."""

from __future__ import annotations

from dataclasses import dataclass


SOURCE_NAMES = ("crt.sh", "certspotter", "hackertarget")


@dataclass(frozen=True, slots=True)
class SourceOutcome:
    name: str
    candidates: tuple[str, ...]
    requests_succeeded: int
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    out_of_scope_observations: int = 0
    invalid_observations: int = 0

    @property
    def succeeded(self) -> bool:
        return self.requests_succeeded > 0

    @property
    def observations(self) -> int:
        return len(self.candidates) + self.out_of_scope_observations + self.invalid_observations


@dataclass(frozen=True, slots=True)
class AssetCandidate:
    hostname: str
    sources: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class FilteredEnumeration:
    assets: tuple[AssetCandidate, ...]
    out_of_scope_observations: int
    invalid_observations: int
