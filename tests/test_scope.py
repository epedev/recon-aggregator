from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from recon_aggregator.scope import Scope, ScopeError, normalize_candidate, normalize_hostname, validate_program_name


class ScopeMatchingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = Scope.from_mapping(
            {
                "program": "example-corp",
                "in_scope": ["example.com", "*.example.com", "*.sub.example.net"],
                "out_scope": ["jira.example.com", "*.private.example.com"],
            }
        )

    def test_exact_and_wildcard_rules(self) -> None:
        self.assertTrue(self.scope.allows("example.com"))
        self.assertTrue(self.scope.allows("www.example.com"))
        self.assertTrue(self.scope.allows("a.b.example.com"))
        self.assertTrue(self.scope.allows("api.sub.example.net"))
        self.assertFalse(self.scope.allows("example.net"))
        self.assertFalse(self.scope.allows("notexample.com"))
        self.assertFalse(self.scope.allows("example.com.evil.test"))

    def test_wildcard_does_not_match_apex_and_deny_overrides_allow(self) -> None:
        wildcard_only = Scope.from_mapping(
            {"program": "example-corp", "in_scope": ["*.example.com"], "out_scope": []}
        )
        self.assertFalse(wildcard_only.allows("example.com"))
        self.assertTrue(wildcard_only.allows("a.example.com"))
        self.assertFalse(self.scope.allows("jira.example.com"))
        self.assertFalse(self.scope.allows("one.private.example.com"))

    def test_normalizes_case_idn_and_trailing_dot(self) -> None:
        self.assertEqual(normalize_hostname("WWW.Example.COM."), "www.example.com")
        self.assertEqual(normalize_hostname("bücher.example"), "xn--bcher-kva.example")
        self.assertTrue(self.scope.allows("WWW.Example.COM."))

    def test_candidate_parser_drops_wildcard_and_invalid_values(self) -> None:
        self.assertEqual(normalize_candidate("WWW.Example.COM."), "www.example.com")
        for value in ("*.example.com", "https://example.com", "example.com/path", "127.0.0.1", "bad host"):
            with self.subTest(value=value):
                self.assertIsNone(normalize_candidate(value))

    def test_invalid_rules_fail_closed(self) -> None:
        invalid_values = (
            "https://example.com",
            "example.com/path",
            "example.com:443",
            "127.0.0.1",
            "foo.*.example.com",
            "*",
            "localhost",
            " example.com",
            "example.com..",
        )
        for value in invalid_values:
            with self.subTest(value=value), self.assertRaises(ScopeError):
                Scope.from_mapping({"program": "example-corp", "in_scope": [value]})

    def test_program_slug_rejects_path_traversal(self) -> None:
        for value in ("../example", "Example", "x/y", "", "a" * 64):
            with self.subTest(value=value), self.assertRaises(ScopeError):
                validate_program_name(value)

    def test_discovery_roots_are_canonical_and_deduplicated(self) -> None:
        scope = Scope.from_mapping(
            {
                "program": "example-corp",
                "in_scope": ["*.Example.com", "example.com.", "api.example.com"],
            }
        )
        self.assertEqual(
            [(root.hostname, root.include_subdomains) for root in scope.discovery_roots],
            [("api.example.com", False), ("example.com", True)],
        )

    def test_scope_hash_is_order_independent(self) -> None:
        first = Scope.from_mapping(
            {"program": "example-corp", "in_scope": ["example.com", "*.example.com"], "out_scope": ["jira.example.com"]}
        )
        second = Scope.from_mapping(
            {"program": "example-corp", "in_scope": ["*.example.com", "example.com"], "out_scope": ["jira.example.com"]}
        )
        self.assertEqual(first.sha256, second.sha256)


class ScopeFileTests(unittest.TestCase):
    def test_scope_file_uses_safe_yaml_and_matches_requested_program(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "scope.yaml"
            path.write_text(
                'program: example-corp\nin_scope:\n  - "*.example.com"\nout_scope:\n  - jira.example.com\n',
                encoding="utf-8",
            )
            loaded = Scope.load(path, expected_program="example-corp")
            self.assertTrue(loaded.allows("www.example.com"))
            with self.assertRaises(ScopeError):
                Scope.load(path, expected_program="other-program")

    def test_duplicate_yaml_keys_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "scope.yaml"
            path.write_text(
                'program: example-corp\nin_scope: [example.com]\nin_scope: [evil.test]\n',
                encoding="utf-8",
            )
            with self.assertRaises(ScopeError):
                Scope.load(path)

    def test_unknown_keys_are_rejected(self) -> None:
        with self.assertRaises(ScopeError):
            Scope.from_mapping(
                {"program": "example-corp", "in_scope": ["example.com"], "paths": ["/admin"]}
            )

    def test_oversized_and_symlink_scope_files_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            large_path = Path(temp_dir) / "large.yaml"
            large_path.write_bytes(b"#" + b" " * (1_048_576 + 1))
            with self.assertRaises(ScopeError):
                Scope.load(large_path)

            target = Path(temp_dir) / "target.yaml"
            target.write_text("program: example-corp\\nin_scope: [example.com]\\n", encoding="utf-8")
            link = Path(temp_dir) / "link.yaml"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks are unavailable")
            with self.assertRaises(ScopeError):
                Scope.load(link)


if __name__ == "__main__":
    unittest.main()
