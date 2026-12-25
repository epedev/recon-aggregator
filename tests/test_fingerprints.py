from __future__ import annotations

import unittest

from recon_aggregator.fingerprints import MAX_EVIDENCE_CHARS, fingerprint
from recon_aggregator.probe import ProbeResult


class FingerprintTests(unittest.TestCase):
    def test_matches_headers_cookie_names_only_and_html_markers(self) -> None:
        secret_cookie_value = "SUPER_SECRET_SESSION_TOKEN_DO_NOT_STORE"
        result = ProbeResult(
            hostname="app.example.com",
            status=200,
            server_header="nginx/1.24.0",
            headers=(
                ("Server", "nginx/1.24.0"),
                ("X-Powered-By", "Express"),
                ("Set-Cookie", f"PHPSESSID={secret_cookie_value}; Path=/; HttpOnly"),
            ),
            body=b'<html><meta name="generator" content="WordPress 6.5.2"><script src="/_next/static/app.js"></script></html>',
        )
        matches = fingerprint(result)
        techs = {m.technology: m for m in matches}

        self.assertIn("Nginx", techs)
        self.assertEqual(techs["Nginx"].version, "1.24.0")
        self.assertIn("Express", techs)
        self.assertIn("PHP", techs)
        self.assertIn("WordPress", techs)
        self.assertEqual(techs["WordPress"].version, "6.5.2")
        self.assertIn("Next.js", techs)

        for match in matches:
            self.assertNotIn(secret_cookie_value, match.evidence)
            self.assertLessEqual(len(match.evidence), MAX_EVIDENCE_CHARS)
