from __future__ import annotations

import unittest

from recon_aggregator.filtering import filter_source_outcomes
from recon_aggregator.models import SourceOutcome
from recon_aggregator.scope import Scope


class FilteringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = Scope.from_mapping(
            {
                "program": "example-corp",
                "in_scope": ["*.example.com"],
                "out_scope": ["jira.example.com"],
            }
        )

    def test_filters_before_deduplicating_and_merges_only_allowed_sources(self) -> None:
        outcomes = (
            SourceOutcome(
                name="crt.sh",
                candidates=("WWW.Example.com.", "jira.example.com", "other.test", "*.example.com"),
                requests_succeeded=1,
            ),
            SourceOutcome(
                name="certspotter",
                candidates=("www.example.com", "JIRA.EXAMPLE.COM", "bad host"),
                requests_succeeded=1,
            ),
        )

        result = filter_source_outcomes(self.scope, outcomes)

        self.assertEqual(len(result.assets), 1)
        self.assertEqual(result.assets[0].hostname, "www.example.com")
        self.assertEqual(result.assets[0].sources, ("certspotter", "crt.sh"))
        self.assertEqual(result.out_of_scope_observations, 3)
        self.assertEqual(result.invalid_observations, 2)

    def test_unknown_source_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            filter_source_outcomes(
                self.scope,
                (SourceOutcome(name="unknown", candidates=("www.example.com",), requests_succeeded=1),),
            )


if __name__ == "__main__":
    unittest.main()
