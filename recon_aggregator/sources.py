"""Passive-only candidate retrieval from fixed public data-source APIs.

No hostname in a provider response is ever resolved or contacted here. Network
requests are restricted to the three constant HTTPS API origins below.
"""

from __future__ import annotations

import asyncio
import json
import os
import random
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from recon_aggregator.models import SOURCE_NAMES, SourceOutcome
from recon_aggregator.scope import DiscoveryRoot, Scope, normalize_candidate


_CRTSH_URL = "https://crt.sh/"
_CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
_HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/"
_MAX_RESPONSE_BYTES = 20 * 1024 * 1024
_MAX_CERTSPOTTER_PAGES = 20
_RETRYABLE_STATUS_CODES = frozenset({429, 502, 503, 504})
_USER_AGENT = "recon-aggregator/0.1.0 (passive scope-filtered enumeration)"


class SourceError(RuntimeError):
    """A passive data source returned an unusable or unsafe response."""


async def _get_bytes(
    client: httpx.AsyncClient,
    url: str,
    *,
    params: dict[str, str],
    headers: dict[str, str] | None = None,
    max_retries: int = 2,
    base_backoff_seconds: float = 1.0,
) -> bytes:
    """Fetch a bounded response from one of the module's constant API URLs with backoff."""
    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            async with client.stream("GET", url, params=params, headers=headers) as response:
                if 300 <= response.status_code < 400:
                    raise SourceError("redirect response refused; redirects are disabled")
                if response.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                    delay = base_backoff_seconds * (2 ** attempt) + random.uniform(0, base_backoff_seconds * 0.25)
                    await asyncio.sleep(delay)
                    continue
                response.raise_for_status()
                declared_length = response.headers.get("content-length")
                if declared_length and declared_length.isdecimal() and int(declared_length) > _MAX_RESPONSE_BYTES:
                    raise SourceError("response exceeded the 20 MiB safety limit")
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > _MAX_RESPONSE_BYTES:
                        raise SourceError("response exceeded the 20 MiB safety limit")
                return bytes(body)
        except SourceError:
            raise
        except httpx.TimeoutException as exc:
            last_exc = SourceError("request timed out")
            if attempt < max_retries:
                delay = base_backoff_seconds * (2 ** attempt) + random.uniform(0, base_backoff_seconds * 0.25)
                await asyncio.sleep(delay)
                continue
            raise last_exc from exc
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in _RETRYABLE_STATUS_CODES and attempt < max_retries:
                last_exc = SourceError(f"request failed: HTTP {exc.response.status_code}")
                delay = base_backoff_seconds * (2 ** attempt) + random.uniform(0, base_backoff_seconds * 0.25)
                await asyncio.sleep(delay)
                continue
            raise SourceError(f"request failed: HTTP {exc.response.status_code}") from exc
        except httpx.RequestError as exc:
            last_exc = SourceError(f"request failed: {type(exc).__name__}")
            if attempt < max_retries:
                delay = base_backoff_seconds * (2 ** attempt) + random.uniform(0, base_backoff_seconds * 0.25)
                await asyncio.sleep(delay)
                continue
            raise last_exc from exc
    raise last_exc or SourceError("request failed after retries")


async def _get_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    params: dict[str, str],
    headers: dict[str, str] | None = None,
) -> Any:
    body = await _get_bytes(client, url, params=params, headers=headers)
    try:
        return json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise SourceError("source returned a non-JSON response") from exc


def parse_crtsh(payload: Any) -> list[str]:
    """Extract raw DNS names from crt.sh JSON rows, preserving scope for caller."""
    if not isinstance(payload, list):
        raise SourceError("crt.sh returned an unexpected JSON shape")
    names: list[str] = []
    for row in payload:
        if not isinstance(row, dict):
            continue
        value = row.get("name_value")
        if isinstance(value, str):
            names.extend(part.strip() for part in value.splitlines() if part.strip())
    return names


def parse_certspotter(payload: Any) -> list[str]:
    """Extract raw DNS names from one Cert Spotter issuance page."""
    if not isinstance(payload, list):
        raise SourceError("Cert Spotter returned an unexpected JSON shape")
    names: list[str] = []
    for issuance in payload:
        if not isinstance(issuance, dict):
            continue
        dns_names = issuance.get("dns_names", [])
        if isinstance(dns_names, list):
            names.extend(name.strip() for name in dns_names if isinstance(name, str) and name.strip())
    return names


def parse_hackertarget(body: str) -> list[str]:
    """Extract hostnames from HackerTarget's documented host,IP text format."""
    stripped = body.strip()
    lowered = stripped.lower()
    if lowered.startswith(("error", "api count", "usage:")) or "<html" in lowered[:512]:
        raise SourceError("HackerTarget returned an error or non-data response")
    names: list[str] = []
    for line in body.splitlines():
        host, separator, _address = line.strip().partition(",")
        if separator and host.strip():
            names.append(host.strip())
    return names


async def _query_crtsh(client: httpx.AsyncClient, root: DiscoveryRoot) -> list[str]:
    query = f"%.{root.hostname}" if root.include_subdomains else root.hostname
    payload = await _get_json(
        client,
        _CRTSH_URL,
        params={"q": query, "output": "json"},
    )
    return parse_crtsh(payload)


async def _query_certspotter(
    client: httpx.AsyncClient,
    root: DiscoveryRoot,
    api_key: str | None,
) -> tuple[list[str], list[str]]:
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else None
    params = {
        "domain": root.hostname,
        "include_subdomains": "true" if root.include_subdomains else "false",
        "expand": "dns_names",
    }
    names: list[str] = []
    warnings: list[str] = []
    after: str | None = None

    for page_number in range(_MAX_CERTSPOTTER_PAGES):
        page_params = dict(params)
        if after is not None:
            page_params["after"] = after
        payload = await _get_json(
            client,
            _CERTSPOTTER_URL,
            params=page_params,
            headers=headers,
        )
        page_names = parse_certspotter(payload)
        if not payload:
            return names, warnings
        names.extend(page_names)

        last = payload[-1] if payload else None
        next_after = last.get("id") if isinstance(last, dict) else None
        if next_after is None or not str(next_after):
            raise SourceError("Cert Spotter pagination page is missing its final issuance id")
        next_after = str(next_after)
        if next_after == after:
            raise SourceError("Cert Spotter pagination cursor did not advance")
        after = next_after
        if page_number + 1 < _MAX_CERTSPOTTER_PAGES:
            await asyncio.sleep(0.25)

    warnings.append(
        f"pagination stopped at the {_MAX_CERTSPOTTER_PAGES}-page safety cap; results may be incomplete"
    )
    return names, warnings


async def _query_hackertarget(client: httpx.AsyncClient, root: DiscoveryRoot) -> list[str]:
    api_key = os.environ.get("HACKERTARGET_API_KEY")
    headers = {"X-API-Key": api_key} if api_key else None
    body = await _get_bytes(
        client,
        _HACKERTARGET_URL,
        params={"q": root.hostname},
        headers=headers,
    )
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SourceError("HackerTarget response was not UTF-8 text") from exc
    return parse_hackertarget(text)


def _safe_error(root: DiscoveryRoot, exc: Exception) -> str:
    detail = str(exc).replace("\n", " ").strip()
    if len(detail) > 240:
        detail = detail[:237] + "..."
    suffix = f": {detail}" if detail else ""
    return f"{root.hostname}: {type(exc).__name__}{suffix}"


async def _collect_source(
    *,
    name: str,
    scope: Scope,
    roots: tuple[DiscoveryRoot, ...],
    client: httpx.AsyncClient,
    query: Callable[[httpx.AsyncClient, DiscoveryRoot], Awaitable[list[str] | tuple[list[str], list[str]]]],
) -> SourceOutcome:
    candidates: list[str] = []
    errors: list[str] = []
    warnings: list[str] = []
    out_of_scope_observations = 0
    invalid_observations = 0
    requests_succeeded = 0

    for index, root in enumerate(roots):
        if index:
            # Stay below free-tier request rates; sources are serialized per API.
            await asyncio.sleep(0.65 if name == "hackertarget" else 0.5)
        try:
            result = await query(client, root)
            if isinstance(result, tuple):
                names, query_warnings = result
                warnings.extend(f"{root.hostname}: {warning}" for warning in query_warnings)
            else:
                names = result
            for raw_name in names:
                hostname = normalize_candidate(raw_name)
                if hostname is None:
                    invalid_observations += 1
                elif not scope.allows(hostname):
                    out_of_scope_observations += 1
                else:
                    candidates.append(hostname)
            requests_succeeded += 1
        except Exception as exc:  # keep other providers and in-scope roots usable
            errors.append(_safe_error(root, exc))

    return SourceOutcome(
        name=name,
        candidates=tuple(candidates),
        requests_succeeded=requests_succeeded,
        errors=tuple(errors),
        warnings=tuple(warnings),
        out_of_scope_observations=out_of_scope_observations,
        invalid_observations=invalid_observations,
    )


async def collect_passive_sources(
    scope: Scope,
    *,
    source_names: tuple[str, ...] = SOURCE_NAMES,
    timeout_seconds: float = 25.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[SourceOutcome, ...]:
    """Query selected public data sources using roots derived from validated scope."""
    if not source_names:
        raise ValueError("at least one passive source must be selected")
    if len(set(source_names)) != len(source_names) or any(name not in SOURCE_NAMES for name in source_names):
        raise ValueError("unknown or duplicate passive source name")
    if timeout_seconds <= 0:
        raise ValueError("timeout must be a positive number")

    timeout = httpx.Timeout(timeout_seconds, connect=min(timeout_seconds, 8.0))
    async with httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": _USER_AGENT, "Accept": "application/json, text/plain;q=0.9"},
        transport=transport,
    ) as client:
        jobs: dict[str, Awaitable[SourceOutcome]] = {}
        for name in source_names:
            if name == "crt.sh":
                jobs[name] = _collect_source(
                    name=name,
                    scope=scope,
                    roots=scope.discovery_roots,
                    client=client,
                    query=_query_crtsh,
                )
            elif name == "certspotter":
                api_key = os.environ.get("CERTSPOTTER_API_KEY")

                async def query_certspotter(
                    source_client: httpx.AsyncClient,
                    root: DiscoveryRoot,
                    token: str | None = api_key,
                ) -> tuple[list[str], list[str]]:
                    return await _query_certspotter(source_client, root, token)

                jobs[name] = _collect_source(
                    name=name,
                    scope=scope,
                    roots=scope.discovery_roots,
                    client=client,
                    query=query_certspotter,
                )
            else:
                jobs[name] = _collect_source(
                    name=name,
                    scope=scope,
                    roots=scope.discovery_roots,
                    client=client,
                    query=_query_hackertarget,
                )

        outcomes = await asyncio.gather(*(jobs[name] for name in source_names))
    return tuple(outcomes)
