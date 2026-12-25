"""M3: JS asset extraction, scope-gated fetching, and unverified candidate detection."""

from __future__ import annotations

import hashlib
import math
import re
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from recon_aggregator.probe import MAX_BODY_BYTES, ProbeError, ProbeResult, fetch_url_pinned
from recon_aggregator.scope import Scope, normalize_hostname
from recon_aggregator.store import JSAssetInput, utc_timestamp


MAX_CANDIDATE_PREVIEW = 120
MAX_JS_TEXT_BYTES = 1_048_576


class _ScriptSrcParser(HTMLParser):
    """Extract <script src="..."> attributes using stdlib HTMLParser."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "script":
            return
        for key, value in attrs:
            if key.lower() == "src" and value and value.strip():
                self.srcs.append(value.strip())


def extract_script_urls(body: bytes, base_url: str) -> list[str]:
    """Extract deduplicated http(s) <script src=...> URLs from bounded HTML bytes."""
    if not body:
        return []
    text = body.decode("utf-8", errors="replace")
    parser = _ScriptSrcParser()
    try:
        parser.feed(text)
        parser.close()
    except Exception:
        return []

    seen: set[str] = set()
    urls: list[str] = []
    for raw_src in parser.srcs:
        resolved = urljoin(base_url, raw_src)
        parsed = urlsplit(resolved)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue
        clean = parsed._replace(fragment="").geturl()
        if clean not in seen:
            seen.add(clean)
            urls.append(clean)
    return urls


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy (bits per character) for candidate secret triage."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _bound_preview(value: str) -> str:
    cleaned = " ".join(value.split())
    if len(cleaned) <= MAX_CANDIDATE_PREVIEW:
        return cleaned
    return cleaned[: MAX_CANDIDATE_PREVIEW - 3] + "..."


def _redact_secret_preview(value: str) -> str:
    if len(value) <= 12:
        return _bound_preview(value[:4] + "..." + value[-2:])
    return _bound_preview(value[:6] + "..." + value[-4:])


_SECRET_PREFIX_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key_id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_live_key", re.compile(r"\bsk_live_[0-9a-zA-Z]{16,64}\b")),
    ("github_pat", re.compile(r"\bghp_[0-9a-zA-Z]{20,64}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,64}\b")),
)

_HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"(?:api[_-]?key|secret|token|auth[_-]?token)\s*[:=]\s*[\"']([A-Za-z0-9_/+=-]{16,128})[\"']",
    re.I,
)

_ENDPOINT_PATH_RE = re.compile(
    r"[\"'](/(?:api|internal|admin)(?:/[A-Za-z0-9._-]+){1,8})[\"']"
)


def extract_candidates(js_bytes: bytes) -> tuple[tuple[str, str, str], ...]:
    """Extract unverified secret & internal endpoint candidates from JS bytes.

    Candidates are strictly for manual triage and are never auto-verified.
    """
    if not js_bytes:
        return ()
    text = js_bytes[:MAX_JS_TEXT_BYTES].decode("utf-8", errors="replace")
    findings: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def _add(kind: str, rule_name: str, preview: str) -> None:
        item = (kind, rule_name, preview)
        if item not in seen:
            seen.add(item)
            findings.append(item)

    for rule_name, pattern in _SECRET_PREFIX_RULES:
        for match in pattern.finditer(text):
            _add("secret", rule_name, _redact_secret_preview(match.group(0)))

    for match in _HIGH_ENTROPY_ASSIGN_RE.finditer(text):
        secret_val = match.group(1)
        if shannon_entropy(secret_val) >= 3.5:
            _add("secret", "high_entropy_assignment", _redact_secret_preview(secret_val))

    for match in _ENDPOINT_PATH_RE.finditer(text):
        _add("endpoint", "internal_path", _bound_preview(match.group(1)))

    return tuple(findings)


def discover_js_from_probe(
    probe_result: ProbeResult,
    *,
    scope_path: str | Path,
    expected_program: str | None = None,
    timeout: float = 10.0,
    max_body_bytes: int = MAX_BODY_BYTES,
) -> list[JSAssetInput]:
    """Extract JS URLs from a ProbeResult, re-gate every URL against scope, and fetch in-scope JS."""
    if probe_result.error is not None or not probe_result.body:
        return []

    base_url = f"{probe_result.scheme}://{probe_result.hostname}/"
    urls = extract_script_urls(probe_result.body, base_url)
    if not urls:
        return []

    scope_file = Path(scope_path)
    records: list[JSAssetInput] = []

    for js_url in urls:
        parsed = urlsplit(js_url)
        raw_host = parsed.hostname or ""
        try:
            js_hostname = normalize_hostname(raw_host)
        except Exception:
            records.append(
                JSAssetInput(
                    source_hostname=probe_result.hostname,
                    js_url=js_url,
                    js_hostname=raw_host or "<invalid>",
                    in_scope=False,
                    fetched=False,
                    error="invalid JS hostname",
                    discovered_at=utc_timestamp(),
                )
            )
            continue

        # Mandatory re-check against scope before touching any JS origin.
        scope = Scope.load(scope_file, expected_program=expected_program)
        if not scope.allows(js_hostname):
            records.append(
                JSAssetInput(
                    source_hostname=probe_result.hostname,
                    js_url=js_url,
                    js_hostname=js_hostname,
                    in_scope=False,
                    fetched=False,
                    discovered_at=utc_timestamp(),
                )
            )
            continue

        try:
            js_res = fetch_url_pinned(
                js_url,
                scope_path=scope_file,
                expected_program=expected_program,
                timeout=timeout,
                max_body_bytes=max_body_bytes,
            )
        except ProbeError as exc:
            records.append(
                JSAssetInput(
                    source_hostname=probe_result.hostname,
                    js_url=js_url,
                    js_hostname=js_hostname,
                    in_scope=True,
                    fetched=False,
                    error=str(exc),
                    discovered_at=utc_timestamp(),
                )
            )
            continue

        if js_res.error is not None:
            records.append(
                JSAssetInput(
                    source_hostname=probe_result.hostname,
                    js_url=js_url,
                    js_hostname=js_hostname,
                    in_scope=True,
                    fetched=False,
                    status_code=js_res.status,
                    error=js_res.error,
                    discovered_at=utc_timestamp(),
                )
            )
            continue

        digest = hashlib.sha256(js_res.body).hexdigest()
        candidates = extract_candidates(js_res.body)
        records.append(
            JSAssetInput(
                source_hostname=probe_result.hostname,
                js_url=js_url,
                js_hostname=js_hostname,
                in_scope=True,
                fetched=True,
                status_code=js_res.status,
                sha256=digest,
                size_bytes=len(js_res.body),
                discovered_at=utc_timestamp(),
                candidates=candidates,
            )
        )

    return records
