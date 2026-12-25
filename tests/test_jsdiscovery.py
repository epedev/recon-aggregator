from __future__ import annotations

import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recon_aggregator.jsdiscovery import discover_js_from_probe, extract_candidates, extract_script_urls
from recon_aggregator.probe import ProbeResult
from recon_aggregator.scope import Scope
from recon_aggregator.store import JSAssetInput, SQLiteStore


class JSDiscoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.scope_path = Path(self.temp_dir.name) / "scope.yaml"
        self.scope_path.write_text(
            "program: example-corp\nin_scope:\n  - '*.example.com'\n",
            encoding="utf-8",
        )
        self.db_path = Path(self.temp_dir.name) / "recon.sqlite3"

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_extract_script_urls_resolves_relative_and_absolute(self) -> None:
        html = b'<script src="/static/app.js"></script><script src="https://cdn.thirdparty.invalid/lib.js"></script>'
        urls = extract_script_urls(html, "https://app.example.com/")
        self.assertEqual(
            urls,
            [
                "https://app.example.com/static/app.js",
                "https://cdn.thirdparty.invalid/lib.js",
            ],
        )

    def test_out_of_scope_js_is_recorded_but_never_fetched(self) -> None:
        probe_res = ProbeResult(
            hostname="app.example.com",
            scheme="https",
            status=200,
            body=b'<script src="/app.js"></script><script src="https://cdn.outside.invalid/analytics.js"></script>',
        )
        fetched_urls: list[str] = []

        def fake_fetch(url: str, **kwargs: object) -> ProbeResult:
            fetched_urls.append(url)
            return ProbeResult(
                hostname="app.example.com",
                status=200,
                body=b'const k = "AKIAIOSFODNN7EXAMPLE"; fetch("/api/v1/users");',
            )

        with patch("recon_aggregator.jsdiscovery.fetch_url_pinned", side_effect=fake_fetch):
            records = discover_js_from_probe(
                probe_res,
                scope_path=self.scope_path,
                expected_program="example-corp",
            )

        self.assertEqual(fetched_urls, ["https://app.example.com/app.js"])
        self.assertEqual(len(records), 2)
        in_scope_rec, out_scope_rec = records
        self.assertTrue(in_scope_rec.in_scope)
        self.assertTrue(in_scope_rec.fetched)
        self.assertIsNotNone(in_scope_rec.sha256)
        self.assertFalse(out_scope_rec.in_scope)
        self.assertFalse(out_scope_rec.fetched)
        kinds = {(k, r) for k, r, _p in in_scope_rec.candidates}
        self.assertIn(("secret", "aws_access_key_id"), kinds)
        self.assertIn(("endpoint", "internal_path"), kinds)

    def test_db_constraints_enforce_unverified_and_out_of_scope_never_fetched(self) -> None:
        scope = Scope.load(self.scope_path, expected_program="example-corp")
        with SQLiteStore(self.db_path) as store:
            run_id = store.create_command_run(scope, command="js")
            with self.assertRaises(sqlite3.IntegrityError):
                store.connection.execute(
                    """
                    INSERT INTO js_assets (
                        run_id, source_hostname, js_url, js_hostname,
                        in_scope, fetched, status_code, sha256, size_bytes, discovered_at
                    ) VALUES (?, 'app.example.com', 'https://bad.invalid/a.js', 'bad.invalid', 0, 1, 200, 'abc', 3, '2026-01-01T00:00:00Z')
                    """,
                    (run_id,),
                )
            inserted = store.persist_js_assets(
                run_id,
                [
                    JSAssetInput(
                        source_hostname="app.example.com",
                        js_url="https://app.example.com/app.js",
                        js_hostname="app.example.com",
                        in_scope=True,
                        fetched=True,
                        status_code=200,
                        sha256="a" * 64,
                        size_bytes=42,
                        candidates=extract_candidates(b'const token = "ghp_1234567890abcdef1234567890abcdef";'),
                    )
                ],
            )
            self.assertEqual(inserted, 1)
