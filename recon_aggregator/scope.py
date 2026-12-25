"""Fail-closed scope parsing and hostname matching for Recon Aggregator M1."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


_PROGRAM_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FORBIDDEN_HOST_CHARS = frozenset("/:?#@%\\[]")


_MAX_SCOPE_BYTES = 1_048_576


class _UniqueKeyLoader(yaml.SafeLoader):
    """Safe YAML loader that refuses ambiguous duplicate mapping keys."""


def _construct_unique_mapping(loader: _UniqueKeyLoader, node: yaml.nodes.MappingNode, deep: bool = False) -> dict:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            duplicate = key in mapping
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "unhashable mapping key",
                key_node.start_mark,
            ) from exc
        if duplicate:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                f"duplicate key {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping
)


class ScopeError(ValueError):
    """Raised when a scope file or hostname rule is invalid."""


def validate_program_name(value: str) -> str:
    """Validate a stable program slug before it is used in a path or query."""
    if not isinstance(value, str) or not _PROGRAM_RE.fullmatch(value):
        raise ScopeError(
            "program must be a 1-63 character lowercase slug using letters, "
            "digits, '.', '_' or '-'; path separators are not allowed"
        )
    return value


def normalize_hostname(value: str) -> str:
    """Return a canonical ASCII FQDN, rejecting URLs, IPs, and malformed names."""
    if not isinstance(value, str) or not value:
        raise ScopeError("hostname must be a non-empty string")
    if value != value.strip():
        raise ScopeError(f"hostname has surrounding whitespace: {value!r}")
    if any(char in value for char in _FORBIDDEN_HOST_CHARS) or "*" in value:
        raise ScopeError(f"expected a hostname, not a URL, path, IP, or wildcard: {value!r}")
    if value.endswith(".."):
        raise ScopeError(f"hostname has more than one trailing dot: {value!r}")

    raw = value[:-1] if value.endswith(".") else value
    try:
        hostname = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ScopeError(f"invalid internationalized hostname: {value!r}") from exc

    if len(hostname) > 253 or "." not in hostname:
        raise ScopeError(f"expected a fully-qualified domain name: {value!r}")
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        raise ScopeError("IP addresses are not valid scope hostnames")

    labels = hostname.split(".")
    if any(len(label) > 63 or not _LABEL_RE.fullmatch(label) for label in labels):
        raise ScopeError(f"invalid DNS label in hostname: {value!r}")
    return hostname


@dataclass(frozen=True, slots=True)
class HostRule:
    """A canonical exact hostname rule or a leftmost-label wildcard rule."""

    hostname: str
    wildcard: bool = False

    @classmethod
    def parse(cls, value: Any, *, field: str) -> "HostRule":
        if not isinstance(value, str) or not value:
            raise ScopeError(f"{field} entries must be non-empty hostname strings")
        if value != value.strip():
            raise ScopeError(f"{field} entry has surrounding whitespace: {value!r}")
        if value.startswith("*."):
            base = value[2:]
            if not base or "*" in base:
                raise ScopeError(f"unsupported wildcard rule: {value!r}")
            return cls(normalize_hostname(base), wildcard=True)
        if "*" in value:
            raise ScopeError(f"wildcards are only allowed as a leading '*.' in {value!r}")
        return cls(normalize_hostname(value), wildcard=False)

    def matches(self, hostname: str) -> bool:
        if not self.wildcard:
            return hostname == self.hostname
        # Wildcards cover one or more labels below their base, never the apex.
        return hostname.endswith("." + self.hostname) and hostname != self.hostname

    def as_text(self) -> str:
        return f"*.{self.hostname}" if self.wildcard else self.hostname


@dataclass(frozen=True, slots=True)
class DiscoveryRoot:
    """A data-source query derived only from a validated in-scope rule."""

    hostname: str
    include_subdomains: bool


@dataclass(frozen=True, slots=True)
class Scope:
    program: str
    in_scope: tuple[HostRule, ...]
    out_scope: tuple[HostRule, ...]

    @classmethod
    def from_mapping(cls, raw: Any, *, expected_program: str | None = None) -> "Scope":
        if not isinstance(raw, dict):
            raise ScopeError("scope YAML must contain a mapping at the document root")
        allowed_keys = {"program", "in_scope", "out_scope"}
        unknown_keys = set(raw) - allowed_keys
        if unknown_keys:
            raise ScopeError(f"unsupported scope keys: {', '.join(sorted(map(str, unknown_keys)))}")

        program = validate_program_name(raw.get("program"))
        if expected_program is not None and program != validate_program_name(expected_program):
            raise ScopeError(
                f"scope program {program!r} does not match requested program {expected_program!r}"
            )

        def parse_rules(field: str, *, required: bool) -> tuple[HostRule, ...]:
            values = raw.get(field)
            if values is None and not required:
                values = []
            if not isinstance(values, list):
                raise ScopeError(f"{field} must be a YAML list of hostname rules")
            if required and not values:
                raise ScopeError("in_scope must contain at least one explicit hostname rule")
            rules: list[HostRule] = []
            seen: set[tuple[str, bool]] = set()
            for value in values:
                rule = HostRule.parse(value, field=field)
                key = (rule.hostname, rule.wildcard)
                if key not in seen:
                    rules.append(rule)
                    seen.add(key)
            return tuple(rules)

        scope = cls(
            program=program,
            in_scope=parse_rules("in_scope", required=True),
            out_scope=parse_rules("out_scope", required=False),
        )
        return scope

    @classmethod
    def load(cls, path: str | Path, *, expected_program: str | None = None) -> "Scope":
        scope_path = Path(path)
        try:
            if scope_path.is_symlink():
                raise ScopeError(f"refusing to load scope through a symlink: {scope_path}")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            descriptor = os.open(scope_path, flags)
            with os.fdopen(descriptor, "rb") as handle:
                if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                    raise ScopeError(f"scope path is not a regular file: {scope_path}")
                content_bytes = handle.read(_MAX_SCOPE_BYTES + 1)
            if len(content_bytes) > _MAX_SCOPE_BYTES:
                raise ScopeError(f"scope file exceeds {_MAX_SCOPE_BYTES} bytes: {scope_path}")
            try:
                content = content_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ScopeError(f"scope file is not valid UTF-8: {scope_path}") from exc
        except ScopeError:
            raise
        except OSError as exc:
            raise ScopeError(f"cannot read scope file {scope_path}: {exc}") from exc
        try:
            raw = yaml.load(content, Loader=_UniqueKeyLoader)
        except (yaml.YAMLError, RecursionError) as exc:
            raise ScopeError(f"invalid YAML in {scope_path}: {exc}") from exc
        return cls.from_mapping(raw, expected_program=expected_program)

    def allows(self, hostname: str) -> bool:
        """Check the deny list first; malformed candidates are always denied."""
        try:
            canonical = normalize_hostname(hostname)
        except ScopeError:
            return False
        if any(rule.matches(canonical) for rule in self.out_scope):
            return False
        return any(rule.matches(canonical) for rule in self.in_scope)

    @property
    def discovery_roots(self) -> tuple[DiscoveryRoot, ...]:
        """Return deduplicated provider queries covered by explicit allow rules."""
        roots: dict[str, bool] = {}
        for rule in self.in_scope:
            roots[rule.hostname] = roots.get(rule.hostname, False) or rule.wildcard
        return tuple(
            DiscoveryRoot(hostname=name, include_subdomains=include_children)
            for name, include_children in sorted(roots.items())
        )

    @property
    def sha256(self) -> str:
        canonical = {
            "program": self.program,
            "in_scope": sorted(rule.as_text() for rule in self.in_scope),
            "out_scope": sorted(rule.as_text() for rule in self.out_scope),
        }
        payload = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()


def normalize_candidate(value: str) -> str | None:
    """Normalize a source value as a hostname; wildcard cert names are not hosts."""
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if not candidate or "*" in candidate:
        return None
    try:
        return normalize_hostname(candidate)
    except ScopeError:
        return None
