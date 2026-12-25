from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recon_aggregator.cli import run_cli
from recon_aggregator.filtering import filter_source_outcomes
from recon_aggregator.models import SourceOutcome
from recon_aggregator.probe import ProbeResult, SkippedHost
from recon_aggregator.report import build_report, export_json
from recon_aggregator.scope import Scope
from recon_aggregator.store import SQLiteStore


class ReportAndCLITests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.scope_path = self.root / "scope.yaml"
        self.scope_path.write_text(
            "program: example-corp\nin_scope:\n  - '*.example.com'\n",
            encoding="utf-8",
        )
        self.db_path = self.root / "recon.sqlite3"
        self.scope = Scope.load(self.scope_path, expected_program="example-corp")

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_report_json_and_cli_subcommands(self) -> None:
        with SQLiteStore(self.db_path) as store:
            outcomes = (SourceOutcome("crt.sh", ("app.example.com",), requests_succeeded=1),)
            store.persist_run(
                scope=self.scope,
                started_at="2026-01-01T00:00:00Z",
                outcomes=outcomes,
                enumeration=filter_source_outcomes(self.scope, outcomes),
            )

        fake_outcomes = [
            ProbeResult(
                hostname="app.example.com",
                scheme="https",
                status=200,
                ip_address="93.184.216.34",
                server_header="nginx/1.25.0",
            ),
            SkippedHost(hostname="bad.invalid", error="out of scope"),
        ]
        with patch("recon_aggregator.cli.probe_many", return_value=fake_outcomes):
            rc = run_cli(
                [
                    "probe",
                    "--program",
                    "example-corp",
                    "--scope-file",
                    str(self.scope_path),
                    "--database",
                    str(self.db_path),
                    "--hosts",
                    "app.example.com,bad.invalid",
                ]
            )
        self.assertEqual(rc, 0)

        out_report = self.root / "report.json"
        rc_report = run_cli(
            [
                "report",
                "--program",
                "example-corp",
                "--database",
                str(self.db_path),
                "--output",
                str(out_report),
            ]
        )
        self.assertEqual(rc_report, 0)
        parsed = json.loads(out_report.read_text(encoding="utf-8"))
        self.assertEqual(parsed["program"], "example-corp")
        self.assertEqual(len(parsed["assets"]), 1)
        self.assertEqual(len(parsed["probes"]), 2)
        self.assertEqual(parsed["probes"][0]["technologies"][0]["technology"], "Nginx")

        rc_diff = run_cli(
            [
                "diff",
                "--program",
                "example-corp",
                "--database",
                str(self.db_path),
            ]
        )
        self.assertEqual(rc_diff, 0)

        with SQLiteStore(self.db_path) as store:
            raw = export_json(build_report(store.connection, "example-corp"))
            self.assertIn("app.example.com", raw)
