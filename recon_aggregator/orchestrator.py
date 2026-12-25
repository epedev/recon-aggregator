"""Bounded-concurrency probe orchestrator using asyncio.Semaphore + ThreadPoolExecutor."""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from recon_aggregator.probe import (
    MAX_BODY_BYTES,
    ProbeError,
    ProbeResult,
    SkippedHost,
    probe_host,
)


async def _probe_many_async(
    hosts: list[str],
    *,
    scope_path: Path,
    expected_program: str | None,
    scheme: str,
    timeout: float,
    max_concurrent: int,
    max_body_bytes: int,
) -> list[ProbeResult | SkippedHost]:
    loop = asyncio.get_running_loop()
    semaphore = asyncio.Semaphore(max_concurrent)

    with ThreadPoolExecutor(max_workers=max_concurrent) as executor:
        async def _run_one(hostname: str) -> ProbeResult | SkippedHost:
            async with semaphore:
                try:
                    return await loop.run_in_executor(
                        executor,
                        lambda: probe_host(
                            hostname,
                            scope_path=scope_path,
                            expected_program=expected_program,
                            scheme=scheme,
                            timeout=timeout,
                            max_body_bytes=max_body_bytes,
                        ),
                    )
                except ProbeError as exc:
                    return SkippedHost(hostname=hostname, scheme=scheme, error=str(exc))
                except Exception as exc:
                    return ProbeResult(
                        hostname=hostname,
                        scheme=scheme,
                        error=f"{type(exc).__name__}: {exc}",
                    )

        return list(await asyncio.gather(*(_run_one(host) for host in hosts)))


def probe_many(
    hostnames: Iterable[str],
    *,
    scope_path: str | Path,
    expected_program: str | None = None,
    scheme: str = "https",
    timeout: float = 10.0,
    max_concurrent: int = 8,
    max_body_bytes: int = MAX_BODY_BYTES,
) -> list[ProbeResult | SkippedHost]:
    """Probe hosts concurrently with bounded semaphore & thread pool, preserving order."""
    if scheme not in ("http", "https"):
        raise ValueError("scheme must be 'http' or 'https'")
    if not isinstance(max_concurrent, int) or isinstance(max_concurrent, bool) or not (1 <= max_concurrent <= 10):
        raise ValueError("max_concurrent must be an integer between 1 and 10")
    if timeout <= 0:
        raise ValueError("timeout must be greater than zero")

    hosts = list(hostnames)
    if not hosts:
        return []

    return asyncio.run(
        _probe_many_async(
            hosts,
            scope_path=Path(scope_path),
            expected_program=expected_program,
            scheme=scheme,
            timeout=timeout,
            max_concurrent=max_concurrent,
            max_body_bytes=max_body_bytes,
        )
    )
