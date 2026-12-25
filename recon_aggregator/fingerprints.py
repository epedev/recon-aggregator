"""Passive technology fingerprinting from already-fetched ProbeResult data."""

from __future__ import annotations

import re
from dataclasses import dataclass

from recon_aggregator.probe import ProbeResult


MAX_EVIDENCE_CHARS = 160
MAX_BODY_INSPECT_BYTES = 262_144


@dataclass(frozen=True, slots=True)
class Match:
    technology: str
    version: str | None = None
    evidence: str = ""


def _bound_evidence(text: str) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) <= MAX_EVIDENCE_CHARS:
        return cleaned
    return cleaned[: MAX_EVIDENCE_CHARS - 3] + "..."


# Linear-time, non-backtracking regexes (no nested quantifiers).
_HEADER_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("Nginx", "server", re.compile(r"\bnginx(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.I)),
    ("Apache", "server", re.compile(r"\bApache(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.I)),
    ("Cloudflare", "server", re.compile(r"\bcloudflare\b", re.I)),
    ("Caddy", "server", re.compile(r"\bCaddy\b", re.I)),
    ("Microsoft-IIS", "server", re.compile(r"\bMicrosoft-IIS(?:/([0-9]+(?:\.[0-9]+){0,2}))?", re.I)),
    ("Envoy", "server", re.compile(r"\benvoy\b", re.I)),
    ("AmazonS3", "server", re.compile(r"\bAmazonS3\b", re.I)),
    ("PHP", "x-powered-by", re.compile(r"\bPHP(?:/([0-9]+(?:\.[0-9]+){0,3}))?", re.I)),
    ("Express", "x-powered-by", re.compile(r"\bExpress\b", re.I)),
    ("ASP.NET", "x-powered-by", re.compile(r"\bASP\.NET\b", re.I)),
    ("Next.js", "x-powered-by", re.compile(r"\bNext\.js(?:\s+([0-9]+(?:\.[0-9]+){0,3}))?", re.I)),
    ("Varnish", "via", re.compile(r"\bvarnish\b", re.I)),
    ("CloudFront", "via", re.compile(r"\bCloudFront\b", re.I)),
)

# Cookie *names* only — cookie values are never extracted or stored.
_COOKIE_NAME_RULES: tuple[tuple[str, str], ...] = (
    ("phpsessid", "PHP"),
    ("jsessionid", "Java"),
    ("asp.net_sessionid", "ASP.NET"),
    ("csrftoken", "Django"),
    ("sessionid", "Django"),
    ("laravel_session", "Laravel"),
    ("_rails_session", "Ruby on Rails"),
    ("wp-settings-", "WordPress"),
    ("__cf_bm", "Cloudflare"),
)

_HTML_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("WordPress", re.compile(r"/wp-content/|/wp-includes/", re.I)),
    ("Next.js", re.compile(r"/_next/static/|__NEXT_DATA__")),
    ("Nuxt.js", re.compile(r"/_nuxt/|__NUXT__")),
    ("React", re.compile(r"data-reactroot|data-reactid")),
    ("Angular", re.compile(r"ng-version=\"([0-9]+(?:\.[0-9]+){0,2})\"")),
    ("Vue.js", re.compile(r"data-v-[0-9a-f]{6,12}")),
    ("Drupal", re.compile(r"Drupal\.settings|/sites/default/files/", re.I)),
    ("Shopify", re.compile(r"cdn\.shopify\.com|Shopify\.theme", re.I)),
)

_GENERATOR_META_RE = re.compile(
    r"<meta\s+[^>]*name=[\"']generator[\"'][^>]*content=[\"']([^\"']{1,100})[\"']",
    re.I,
)


def _cookie_name_from_header(value: str) -> str | None:
    """Extract only the cookie name before '=', discarding the value entirely."""
    first_part = value.split(";", 1)[0]
    name, sep, _cookie_val = first_part.partition("=")
    if not sep:
        return None
    cleaned = name.strip()
    return cleaned or None


def fingerprint(result: ProbeResult) -> list[Match]:
    """Passively identify technologies from an already-fetched ProbeResult."""
    matches: list[Match] = []
    seen_techs: set[tuple[str, str | None]] = set()

    def _add(tech: str, version: str | None, evidence: str) -> None:
        key = (tech, version)
        if key in seen_techs:
            return
        seen_techs.add(key)
        matches.append(
            Match(
                technology=tech,
                version=version,
                evidence=_bound_evidence(evidence),
            )
        )

    headers_list: list[tuple[str, str]] = list(result.headers)
    if result.server_header and not any(k.lower() == "server" for k, _ in headers_list):
        headers_list.append(("Server", result.server_header))

    for header_name, header_val in headers_list:
        lowered_name = header_name.lower()
        if lowered_name == "set-cookie":
            cookie_name = _cookie_name_from_header(header_val)
            if cookie_name:
                lowered_cookie = cookie_name.lower()
                for prefix, tech in _COOKIE_NAME_RULES:
                    if lowered_cookie == prefix or (prefix.endswith("-") and lowered_cookie.startswith(prefix)):
                        _add(tech, None, f"cookie:{cookie_name}")
            continue

        for tech, target_header, pattern in _HEADER_RULES:
            if lowered_name == target_header:
                m = pattern.search(header_val)
                if m:
                    ver = m.group(1) if m.lastindex and m.group(1) else None
                    _add(tech, ver, f"{header_name}: {header_val}")

    if result.body:
        text = result.body[:MAX_BODY_INSPECT_BYTES].decode("utf-8", errors="replace")
        gen_match = _GENERATOR_META_RE.search(text)
        if gen_match:
            gen_value = gen_match.group(1).strip()
            parts = gen_value.split(None, 1)
            tech_name = parts[0]
            ver = parts[1] if len(parts) > 1 and parts[1][:1].isdigit() else None
            _add(tech_name, ver, f"meta[generator]: {gen_value}")

        for tech, pattern in _HTML_RULES:
            m = pattern.search(text)
            if m:
                ver = m.group(1) if m.lastindex and m.group(1) else None
                _add(tech, ver, f"html:{m.group(0)}")

    return matches
