from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from recon_aggregator.orchestrator import probe_many
from recon_aggregator.probe import ProbeError, ProbeResult, SkippedHost


class OrchestratorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.scope_path = Path(self.temp_dir.name) / "scope.yaml"
        self.scope_path.write_text(
            "program: example-corp\nin_scope:\n  - '*.example.com'\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_invalid_max_concurrent_rejected_before_work(self) -> None:
        for bad in (0, 11, -1, True):
            with self.subTest(max_concurrent=bad):
                with self.assertRaises(ValueError):
                    probe_many(
                        ["a.example.com"],
                        scope_path=self.scope_path,
                        expected_program="example-corp",
                        max_concurrent=bad,  # type: ignore[arg-type]
                    )

    def test_concurrency_bound_is_enforced_and_skip_does_not_abort(self) -> None:
        lock = threading.Lock()
        active = 0
        peak = 0

        def fake_probe(hostname: str, **kwargs: object) -> ProbeResult:
            nonlocal active, peak
            if hostname == "bad.example.com":
                raise ProbeError("Refusing non-public IP")
            with lock:
                active += 1
                peak = max(peak, active)
            time.sleep(0.05)
            with lock:
                active -= 1
            return ProbeResult(hostname=hostname, status=200, ip_address="93.184.216.34")

        hosts = [
            "a.example.com",
            "bad.example.com",
            "b.example.com",
            "c.example.com",
            "d.example.com",
            "e.example.com",
        ]
        with patch("recon_aggregator.orchestrator.probe_host", side_effect=fake_probe):
            results = probe_many(
                hosts,
                scope_path=self.scope_path,
                expected_program="example-corp",
                max_concurrent=2,
            )

        self.assertLessEqual(peak, 2)
        self.assertGreaterEqual(peak, 1)
        self.assertEqual([r.hostname for r in results], hosts)
        self.assertIsInstance(results[1], SkippedHost)
        self.assertIsInstance(results[0], ProbeResult)
        self.assertEqual(results[0].status, 200)  # type: ignore[union-attr]
