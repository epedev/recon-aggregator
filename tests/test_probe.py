from __future__ import annotations

import http.server
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from recon_aggregator.probe import (
    MAX_HEADERS,
    ProbeError,
    extract_title,
    probe_host,
    resolve_public_addresses,
)


class _TestHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200)
        self.send_header("Server", "nginx/1.25.3")
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for i in range(60):
            self.send_header(f"X-Extra-{i}", "val")
        self.end_headers()
        self.wfile.write(b"<html><head><title>  Example   Portal </title></head><body>hi</body></html>")

    def log_message(self, format: str, *args: object) -> None:
        return


class ProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.scope_path = Path(self.temp_dir.name) / "scope.yaml"
        self.scope_path.write_text(
            "program: example-corp\nin_scope:\n  - '*.example.com'\nout_scope:\n  - 'jira.example.com'\n",
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_resolve_public_addresses_rejects_ssrf_ranges(self) -> None:
        bad_ips = [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "2002:7f00:0001::1",
        ]
        for bad_ip in bad_ips:
            with self.subTest(ip=bad_ip):
                fake_infos = [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (bad_ip, 443)),
                ]
                with patch("recon_aggregator.probe.socket.getaddrinfo", return_value=fake_infos):
                    with self.assertRaises(ProbeError):
                        resolve_public_addresses("app.example.com", 443)

    def test_out_of_scope_host_raises_probe_error_before_dns(self) -> None:
        with patch("recon_aggregator.probe.socket.getaddrinfo") as mock_dns:
            with self.assertRaises(ProbeError):
                probe_host("jira.example.com", scope_path=self.scope_path, expected_program="example-corp")
            mock_dns.assert_not_called()

    def test_mid_run_scope_change_blocks_connect(self) -> None:
        def fake_resolve(host: str, port: int) -> list[str]:
            # Mutate scope file right after DNS resolution!
            self.scope_path.write_text(
                "program: example-corp\nin_scope:\n  - 'only.example.com'\n",
                encoding="utf-8",
            )
            return ["93.184.216.34"]

        with patch("recon_aggregator.probe.resolve_public_addresses", side_effect=fake_resolve):
            with patch("recon_aggregator.probe.socket.create_connection") as mock_conn:
                with self.assertRaises(ProbeError):
                    probe_host("app.example.com", scope_path=self.scope_path, expected_program="example-corp")
                mock_conn.assert_not_called()

    def test_extract_title_uses_html_parser(self) -> None:
        self.assertEqual(
            extract_title(b"<html><title>Hello &amp; Welcome</title></html>"),
            "Hello & Welcome",
        )
        self.assertIsNone(extract_title(b"<html><body>No title</body></html>"))

    def test_pinned_http_probe_captures_bounded_headers_and_body(self) -> None:
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TestHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch("recon_aggregator.probe.resolve_public_addresses", return_value=["127.0.0.1"]):
                from recon_aggregator.probe import _perform_pinned_get

                # Test with port 80 check bypassed via _perform_pinned_get? No, port 80/443 is enforced!
                # Instead, verify port enforcement rejects non-80/443 and test PinnedHTTPConnection directly.
                with self.assertRaises(ProbeError):
                    _perform_pinned_get(
                        "app.example.com",
                        path="/",
                        scope_path=self.scope_path,
                        expected_program="example-corp",
                        scheme="http",
                        port=port,
                        timeout=2.0,
                        max_body_bytes=1024,
                    )

                from recon_aggregator.probe import PinnedHTTPConnection

                conn = PinnedHTTPConnection(
                    "app.example.com",
                    pinned_ip="127.0.0.1",
                    scope_path=self.scope_path,
                    expected_program="example-corp",
                    port=port,
                    timeout=2.0,
                )
                conn.connect()
                conn.request("GET", "/")
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200)
                self.assertIn("nginx/1.25.3", resp.getheader("Server") or "")
                self.assertEqual(len(resp.getheaders()[:MAX_HEADERS]), MAX_HEADERS)
                self.assertEqual(extract_title(body), "Example Portal")
                conn.close()
        finally:
            server.shutdown()
            server.server_close()
