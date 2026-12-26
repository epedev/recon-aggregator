from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

from recon_aggregator.cli import run_cli
from recon_aggregator.filtering import filter_source_outcomes
from recon_aggregator.models import SourceOutcome
from recon_aggregator.scope import Scope
from recon_aggregator.store import SQLiteStore
from recon_aggregator.triage import (
    TriageError,
    format_triage_html,
    format_triage_markdown,
    run_ollama_triage,
)


class TriageTests(unittest.TestCase):
    def test_refuses_non_local_ollama_host(self) -> None:
        with self.assertRaises(TriageError):
            run_ollama_triage(
                {"program": "example-corp"},
                ollama_url="https://remote.example.com:11434",
            )

    def test_parses_ollama_json_and_escapes_html(self) -> None:
        fake_ai_payload = {
            "summary": "Two hosts found.",
            "high_interest_targets": [
                {
                    "hostname": "admin.example.com",
                    "category": "admin-panel",
                    "reason": "Title <script>alert(1)</script> returned 403",
                }
            ],
            "tech_stack_observations": [{"technology": "Nginx", "notes": "Reverse proxy"}],
            "js_and_endpoint_leads": [
                {"source_hostname": "app.example.com", "lead": "/api/v1/users", "note": "Check auth"}
            ],
            "diff_highlights": ["+ admin.example.com"],
        }

        def handler(request: httpx.Request) -> httpx.Response:
            self.assertEqual(request.url.host, "127.0.0.1")
            self.assertEqual(request.url.path, "/api/generate")
            return httpx.Response(200, json={"response": json.dumps(fake_ai_payload)})

        triage = run_ollama_triage(
            {"program": "example-corp", "assets": [], "probes": [], "js_assets": [], "diff": {}},
            model="llama3.1",
            transport=httpx.MockTransport(handler),
        )
        md = format_triage_markdown(triage)
        self.assertIn("admin.example.com", md)
        self.assertIn("Nginx", md)

        html_doc = format_triage_html(triage)
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_doc)

    def test_cli_triage_writes_static_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db_path = root / "recon.sqlite3"
            out_html = root / "triage.html"
            scope = Scope.from_mapping({"program": "example-corp", "in_scope": ["*.example.com"]})
            with SQLiteStore(db_path) as store:
                outcomes = (SourceOutcome("crt.sh", ("app.example.com",), requests_succeeded=1),)
                store.persist_run(
                    scope=scope,
                    started_at="2026-01-01T00:00:00Z",
                    outcomes=outcomes,
                    enumeration=filter_source_outcomes(scope, outcomes),
                )

            fake_triage = {
                "program": "example-corp",
                "model": "llama3.1",
                "summary": "1 asset indexed.",
                "high_interest_targets": [],
                "tech_stack_observations": [],
                "js_and_endpoint_leads": [],
                "diff_highlights": [],
            }
            with patch("recon_aggregator.cli.run_ollama_triage", return_value=fake_triage):
                rc = run_cli(
                    [
                        "triage",
                        "--program",
                        "example-corp",
                        "--database",
                        str(db_path),
                        "--format",
                        "html",
                        "--output",
                        str(out_html),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertTrue(out_html.exists())
            self.assertIn("AI Recon Triage", out_html.read_text(encoding="utf-8"))
