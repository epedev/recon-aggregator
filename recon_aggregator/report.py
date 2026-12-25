"""M5: Structured JSON report export for downstream triage."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from recon_aggregator.diffing import diff_program


def _now_utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_report(connection: sqlite3.Connection, program: str) -> dict[str, Any]:
    """Assemble current assets, latest probes + fingerprints, JS discovery, and diff."""
    asset_rows = connection.execute(
        """
        SELECT DISTINCT a.hostname, a.source, a.first_seen, a.last_seen
        FROM assets AS a
        JOIN run_assets AS ra ON ra.asset_id = a.id
        JOIN runs AS r ON r.id = ra.run_id
        WHERE r.program = ? AND a.in_scope = 1
        ORDER BY a.hostname
        """,
        (program,),
    ).fetchall()

    assets = [
        {
            "hostname": str(r["hostname"]),
            "sources": json.loads(r["source"]),
            "first_seen": str(r["first_seen"]),
            "last_seen": str(r["last_seen"]),
        }
        for r in asset_rows
    ]

    latest_probe_run = connection.execute(
        """
        SELECT id, started_at, finished_at
        FROM runs
        WHERE program = ? AND command = 'probe'
        ORDER BY started_at DESC, rowid DESC
        LIMIT 1
        """,
        (program,),
    ).fetchone()

    probes: list[dict[str, Any]] = []
    if latest_probe_run is not None:
        probe_rows = connection.execute(
            """
            SELECT id, hostname, scheme, ip_address, status_code, title,
                   server_header, tls_version, tls_sha256_fingerprint,
                   body_truncated, skipped, error, probed_at
            FROM probes
            WHERE run_id = ?
            ORDER BY hostname, scheme
            """,
            (latest_probe_run["id"],),
        ).fetchall()
        for pr in probe_rows:
            tech_rows = connection.execute(
                """
                SELECT technology, version, evidence
                FROM probe_technologies
                WHERE probe_id = ?
                ORDER BY technology, version
                """,
                (pr["id"],),
            ).fetchall()
            probes.append(
                {
                    "hostname": str(pr["hostname"]),
                    "scheme": str(pr["scheme"]),
                    "ip_address": pr["ip_address"],
                    "status_code": pr["status_code"],
                    "title": pr["title"],
                    "server_header": pr["server_header"],
                    "tls_version": pr["tls_version"],
                    "tls_sha256_fingerprint": pr["tls_sha256_fingerprint"],
                    "body_truncated": bool(pr["body_truncated"]),
                    "skipped": bool(pr["skipped"]),
                    "error": pr["error"],
                    "probed_at": str(pr["probed_at"]),
                    "technologies": [
                        {
                            "technology": str(tr["technology"]),
                            "version": tr["version"],
                            "evidence": str(tr["evidence"]),
                        }
                        for tr in tech_rows
                    ],
                }
            )

    latest_js_run = connection.execute(
        """
        SELECT id
        FROM runs
        WHERE program = ? AND command = 'js'
        ORDER BY started_at DESC, rowid DESC
        LIMIT 1
        """,
        (program,),
    ).fetchone()

    js_assets: list[dict[str, Any]] = []
    if latest_js_run is not None:
        js_rows = connection.execute(
            """
            SELECT id, source_hostname, js_url, js_hostname, in_scope,
                   fetched, status_code, sha256, size_bytes, error, discovered_at
            FROM js_assets
            WHERE run_id = ?
            ORDER BY source_hostname, js_url
            """,
            (latest_js_run["id"],),
        ).fetchall()
        for jr in js_rows:
            cand_rows = connection.execute(
                """
                SELECT kind, rule_name, match_preview, verified
                FROM js_candidates
                WHERE js_asset_id = ?
                ORDER BY kind, rule_name
                """,
                (jr["id"],),
            ).fetchall()
            js_assets.append(
                {
                    "source_hostname": str(jr["source_hostname"]),
                    "js_url": str(jr["js_url"]),
                    "js_hostname": str(jr["js_hostname"]),
                    "in_scope": bool(jr["in_scope"]),
                    "fetched": bool(jr["fetched"]),
                    "status_code": jr["status_code"],
                    "sha256": jr["sha256"],
                    "size_bytes": jr["size_bytes"],
                    "error": jr["error"],
                    "discovered_at": str(jr["discovered_at"]),
                    "candidates": [
                        {
                            "kind": str(cr["kind"]),
                            "rule_name": str(cr["rule_name"]),
                            "match_preview": str(cr["match_preview"]),
                            "verified": bool(cr["verified"]),
                        }
                        for cr in cand_rows
                    ],
                }
            )

    diff = diff_program(connection, program)
    return {
        "schema_version": 1,
        "generated_at": _now_utc(),
        "program": program,
        "assets": assets,
        "latest_probe_run_id": str(latest_probe_run["id"]) if latest_probe_run else None,
        "probes": probes,
        "latest_js_run_id": str(latest_js_run["id"]) if latest_js_run else None,
        "js_assets": js_assets,
        "diff": {
            "enum": {
                "latest_run_id": diff.enum_diff.latest_run_id,
                "previous_run_id": diff.enum_diff.previous_run_id,
                "new_hosts": list(diff.enum_diff.new_hosts),
                "not_seen_hosts": list(diff.enum_diff.not_seen_hosts),
                "unchanged_count": diff.enum_diff.unchanged_count,
            },
            "probe": {
                "latest_run_id": diff.probe_diff.latest_run_id,
                "previous_run_id": diff.probe_diff.previous_run_id,
                "status_changes": [
                    {
                        "hostname": sc.hostname,
                        "scheme": sc.scheme,
                        "previous_status": sc.previous_status,
                        "current_status": sc.current_status,
                    }
                    for sc in diff.probe_diff.status_changes
                ],
                "tech_changes": [
                    {
                        "hostname": tc.hostname,
                        "added": list(tc.added),
                        "removed": list(tc.removed),
                    }
                    for tc in diff.probe_diff.tech_changes
                ],
            },
        },
    }


def export_json(report: dict[str, Any], *, indent: int = 2) -> str:
    """Serialize a structured report dictionary to JSON."""
    return json.dumps(report, indent=indent, sort_keys=False)
