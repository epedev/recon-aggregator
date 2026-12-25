from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from pathlib import Path

from recon_aggregator.filtering import filter_source_outcomes
from recon_aggregator.models import AssetCandidate, FilteredEnumeration, SourceOutcome
from recon_aggregator.scope import Scope, ScopeError
from recon_aggregator.store import SQLiteStore, StoreError, utc_timestamp


class SQLiteStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.temp_dir.name) / "data" / "recon.sqlite3"
        self.scope = Scope.from_mapping(
            {
                "program": "example-corp",
                "in_scope": ["*.example.com"],
                "out_scope": ["jira.example.com"],
            }
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_assets_are_deduplicated_and_provenance_is_retained_across_runs(self) -> None:
        first_outcomes = (
            SourceOutcome("crt.sh", ("app.example.com", "jira.example.com"), requests_succeeded=1),
        )
        second_outcomes = (
            SourceOutcome("certspotter", ("app.example.com",), requests_succeeded=1),
        )

        with SQLiteStore(self.database_path) as store:
            first = store.persist_run(
                scope=self.scope,
                started_at=utc_timestamp(),
                outcomes=first_outcomes,
                enumeration=filter_source_outcomes(self.scope, first_outcomes),
            )
            second = store.persist_run(
                scope=self.scope,
                started_at=utc_timestamp(),
                outcomes=second_outcomes,
                enumeration=filter_source_outcomes(self.scope, second_outcomes),
            )
            assets = store.list_assets(program="example-corp")
            run_count = store._connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            run_asset_count = store._connection.execute("SELECT COUNT(*) FROM run_assets").fetchone()[0]

        self.assertEqual(first.status, "completed")
        self.assertEqual(second.status, "completed")
        self.assertEqual(first.asset_count, 1)
        self.assertEqual(second.asset_count, 1)
        self.assertEqual(run_count, 2)
        self.assertEqual(run_asset_count, 2)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["hostname"], "app.example.com")
        self.assertEqual(json.loads(assets[0]["source"]), ["certspotter", "crt.sh"])
        self.assertEqual(assets[0]["in_scope"], 1)
        self.assertEqual(assets[0]["first_seen"], first.finished_at)
        self.assertEqual(assets[0]["last_seen"], second.finished_at)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.database_path.stat().st_mode), 0o600)

    def test_persistence_gate_rejects_out_of_scope_asset_before_any_run_write(self) -> None:
        outcomes = (SourceOutcome("crt.sh", ("app.example.com",), requests_succeeded=1),)
        bypassed_filter = FilteredEnumeration(
            assets=(AssetCandidate("jira.example.com", ("crt.sh",)),),
            out_of_scope_observations=0,
            invalid_observations=0,
        )
        with SQLiteStore(self.database_path) as store:
            with self.assertRaises(ScopeError):
                store.persist_run(
                    scope=self.scope,
                    started_at=utc_timestamp(),
                    outcomes=outcomes,
                    enumeration=bypassed_filter,
                )
            self.assertEqual(store.list_assets(), ())
            self.assertEqual(store._connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0], 0)

    def test_run_records_partial_source_failure(self) -> None:
        outcomes = (
            SourceOutcome("crt.sh", ("app.example.com",), requests_succeeded=1),
            SourceOutcome("certspotter", (), requests_succeeded=0, errors=("example.com: timeout",)),
        )
        with SQLiteStore(self.database_path) as store:
            run = store.persist_run(
                scope=self.scope,
                started_at=utc_timestamp(),
                outcomes=outcomes,
                enumeration=filter_source_outcomes(self.scope, outcomes),
            )
            stats = store._connection.execute("SELECT source_stats FROM runs WHERE id = ?", (run.run_id,)).fetchone()[0]
        self.assertEqual(run.status, "partial")
        self.assertIn("timeout", stats)

    def test_symlink_database_is_refused(self) -> None:
        if not hasattr(os, "symlink"):
            self.skipTest("symlink is unavailable")
        target = Path(self.temp_dir.name) / "target.sqlite3"
        target.touch()
        link = Path(self.temp_dir.name) / "link.sqlite3"
        link.symlink_to(target)
        with self.assertRaises(StoreError):
            SQLiteStore(link)


if __name__ == "__main__":
    unittest.main()
