from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path

import httpx

from recon_aggregator.filtering import filter_source_outcomes
from recon_aggregator.models import SourceOutcome
from recon_aggregator.probe import ProbeResult
from recon_aggregator.scope import Scope
from recon_aggregator.sources import collect_passive_sources
from recon_aggregator.store import SQLiteStore
from recon_aggregator.diffing import diff_program


class DiffingAndBackoffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "recon.sqlite3"
        self.scope = Scope.from_mapping(
            {
                "program": "example-corp",
                "in_scope": ["*.example.com"],
            }
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_diff_enum_and_probe_runs(self) -> None:
        with SQLiteStore(self.db_path) as store:
            o1 = (SourceOutcome("crt.sh", ("a.example.com", "old.example.com"), requests_succeeded=1),)
            store.persist_run(
                scope=self.scope,
                started_at="2026-01-01T00:00:00Z",
                outcomes=o1,
                enumeration=filter_source_outcomes(self.scope, o1),
            )
            o2 = (SourceOutcome("crt.sh", ("a.example.com", "new.example.com"), requests_succeeded=1),)
            store.persist_run(
                scope=self.scope,
                started_at="2026-01-02T00:00:00Z",
                outcomes=o2,
                enumeration=filter_source_outcomes(self.scope, o2),
            )

            p1 = store.create_command_run(self.scope, command="probe", started_at="2026-01-01T01:00:00Z")
            store.persist_probes(
                p1,
                [
                    ProbeResult(
                        hostname="a.example.com",
                        scheme="https",
                        status=200,
                        ip_address="93.184.216.34",
                        server_header="nginx/1.22.0",
                    )
                ],
            )
            p2 = store.create_command_run(self.scope, command="probe", started_at="2026-01-02T01:00:00Z")
            store.persist_probes(
                p2,
                [
                    ProbeResult(
                        hostname="a.example.com",
                        scheme="https",
                        status=403,
                        ip_address="93.184.216.34",
                        server_header="cloudflare",
                    )
                ],
            )

            diff = diff_program(store.connection, "example-corp")

        self.assertEqual(diff.enum_diff.new_hosts, ("new.example.com",))
        self.assertEqual(diff.enum_diff.not_seen_hosts, ("old.example.com",))
        self.assertEqual(diff.enum_diff.unchanged_count, 1)
        self.assertEqual(len(diff.probe_diff.status_changes), 1)
        self.assertEqual(diff.probe_diff.status_changes[0].previous_status, 200)
        self.assertEqual(diff.probe_diff.status_changes[0].current_status, 403)
        self.assertEqual(diff.probe_diff.tech_changes[0].added, ("Cloudflare",))
        self.assertEqual(diff.probe_diff.tech_changes[0].removed, ("Nginx 1.22.0",))

    def test_sources_retries_transient_429_with_backoff(self) -> None:
        attempts = 0

        async def handler(request: httpx.Request) -> httpx.Response:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                return httpx.Response(429)
            return httpx.Response(200, json=[{"name_value": "app.example.com"}])

        outcomes = asyncio.run(
            collect_passive_sources(
                self.scope,
                source_names=("crt.sh",),
                transport=httpx.MockTransport(handler),
                timeout_seconds=2.0,
            )
        )
        self.assertEqual(attempts, 2)
        self.assertTrue(outcomes[0].succeeded)
        self.assertEqual(outcomes[0].candidates, ("app.example.com",))
