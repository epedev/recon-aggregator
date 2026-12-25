from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from recon_aggregator.cli import run_cli
from recon_aggregator.models import SourceOutcome


class CliIntegrationTests(unittest.TestCase):
    def _write_scope(self, path: Path, program: str = "example-corp") -> None:
        path.write_text(
            f'program: {program}\nin_scope: ["*.example.com"]\nout_scope: ["jira.example.com"]\n',
            encoding="utf-8",
        )

    def test_cli_lists_and_stores_only_scope_approved_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            scope_path = Path(temp_dir) / "scope.yaml"
            database_path = Path(temp_dir) / "data" / "recon.sqlite3"
            self._write_scope(scope_path)

            async def fake_collect(_scope, **_kwargs):
                return (
                    SourceOutcome(
                        "crt.sh",
                        ("www.example.com", "jira.example.com", "outside.invalid"),
                        requests_succeeded=1,
                    ),
                )

            stdout = io.StringIO()
            stderr = io.StringIO()
            with patch("recon_aggregator.runner.collect_passive_sources", new=fake_collect):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    result = run_cli(
                        [
                            "enum",
                            "--program",
                            "example-corp",
                            "--scope-file",
                            str(scope_path),
                            "--database",
                            str(database_path),
                            "--sources",
                            "crt.sh",
                        ]
                    )

            self.assertEqual(result, 0)
            self.assertIn("www.example.com\t[crt.sh]", stdout.getvalue())
            self.assertNotIn("jira.example.com", stdout.getvalue())
            self.assertNotIn("outside.invalid", stdout.getvalue())
            self.assertIn("No candidate hostname was resolved or contacted", stdout.getvalue())
            import sqlite3

            with sqlite3.connect(database_path) as connection:
                rows = connection.execute("SELECT hostname, source, in_scope FROM assets").fetchall()
                stored_sources = json.loads(rows[0][1])
            self.assertEqual(rows, [("www.example.com", '["crt.sh"]', 1)])
            self.assertEqual(stored_sources, ["crt.sh"])

    def test_program_mismatch_is_rejected_before_source_or_database(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            scope_path = Path(temp_dir) / "scope.yaml"
            database_path = Path(temp_dir) / "not-created.sqlite3"
            self._write_scope(scope_path, program="other-program")

            async def forbidden_collect(*_args, **_kwargs):
                raise AssertionError("source access must not happen for a mismatched scope")

            stdout = io.StringIO()
            stderr = io.StringIO()
            with patch("recon_aggregator.runner.collect_passive_sources", new=forbidden_collect):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    result = run_cli(
                        [
                            "enum",
                            "--program",
                            "example-corp",
                            "--scope-file",
                            str(scope_path),
                            "--database",
                            str(database_path),
                            "--sources",
                            "crt.sh",
                        ]
                    )

            self.assertEqual(result, 2)
            self.assertIn("does not match requested program", stderr.getvalue())
            self.assertFalse(database_path.exists())

    def test_program_path_traversal_is_rejected(self) -> None:
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            result = run_cli(["enum", "--program", "../example"])
        self.assertEqual(result, 2)
        self.assertIn("path separators are not allowed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
