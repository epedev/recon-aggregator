from __future__ import annotations

import asyncio
import unittest

import httpx

from recon_aggregator.filtering import filter_source_outcomes
from recon_aggregator.models import SOURCE_NAMES
from recon_aggregator.scope import Scope
from recon_aggregator.sources import (
    SourceError,
    collect_passive_sources,
    parse_certspotter,
    parse_crtsh,
    parse_hackertarget,
)


class SourceParserTests(unittest.TestCase):
    def test_crtsh_splits_san_names_without_treating_wildcards_as_hosts(self) -> None:
        self.assertEqual(
            parse_crtsh([{"name_value": "one.example.com\n*.example.com\r\ntwo.example.com"}]),
            ["one.example.com", "*.example.com", "two.example.com"],
        )
        with self.assertRaises(SourceError):
            parse_crtsh({"name_value": "example.com"})

    def test_certspotter_parses_names_and_hackertarget_rejects_errors(self) -> None:
        self.assertEqual(
            parse_certspotter([{"dns_names": ["one.example.com", "*.example.com", None]}]),
            ["one.example.com", "*.example.com"],
        )
        self.assertEqual(parse_hackertarget("one.example.com,192.0.2.1\n"), ["one.example.com"])
        with self.assertRaises(SourceError):
            parse_hackertarget("error invalid host")


class SourceCollectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = Scope.from_mapping(
            {
                "program": "example-corp",
                "in_scope": ["*.example.com"],
                "out_scope": ["jira.example.com"],
            }
        )

    def test_fixed_sources_paginate_and_only_in_scope_names_survive_gate(self) -> None:
        requests: list[httpx.Request] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            if request.url.host == "crt.sh":
                return httpx.Response(
                    200,
                    json=[
                        {"name_value": "app.example.com\njira.example.com\n*.example.com"},
                        {"name_value": "foreign.invalid"},
                    ],
                )
            if request.url.host == "api.certspotter.com":
                if "after" in request.url.params:
                    return httpx.Response(200, json=[])
                return httpx.Response(
                    200,
                    json=[{"id": "page-1", "dns_names": ["app.example.com", "outside.invalid"]}],
                )
            if request.url.host == "api.hackertarget.com":
                return httpx.Response(
                    200,
                    text="app.example.com,192.0.2.1\noutside.invalid,192.0.2.2\n",
                )
            return httpx.Response(500)

        outcomes = asyncio.run(
            collect_passive_sources(
                self.scope,
                source_names=SOURCE_NAMES,
                transport=httpx.MockTransport(handler),
                timeout_seconds=2,
            )
        )
        filtered = filter_source_outcomes(self.scope, outcomes)

        self.assertEqual([outcome.name for outcome in outcomes], list(SOURCE_NAMES))
        self.assertTrue(all(outcome.succeeded for outcome in outcomes))
        self.assertTrue(all(outcome.candidates == ("app.example.com",) for outcome in outcomes))
        self.assertTrue(all(outcome.out_of_scope_observations > 0 for outcome in outcomes))
        self.assertTrue(any("after" in request.url.params for request in requests))
        self.assertEqual(len(filtered.assets), 1)
        self.assertEqual(filtered.assets[0].hostname, "app.example.com")
        self.assertEqual(filtered.assets[0].sources, tuple(sorted(SOURCE_NAMES)))
        self.assertEqual(filtered.out_of_scope_observations, 4)
        self.assertEqual(filtered.invalid_observations, 1)
        self.assertTrue(all(request.url.scheme == "https" for request in requests))
        self.assertTrue(
            {request.url.host for request in requests}.issubset(
                {"crt.sh", "api.certspotter.com", "api.hackertarget.com"}
            )
        )

    def test_redirect_is_refused_without_following_to_a_candidate(self) -> None:
        requests: list[httpx.Request] = []

        async def handler(request: httpx.Request) -> httpx.Response:
            requests.append(request)
            return httpx.Response(302, headers={"Location": "https://www.example.com/"})

        outcomes = asyncio.run(
            collect_passive_sources(
                self.scope,
                source_names=("crt.sh",),
                transport=httpx.MockTransport(handler),
                timeout_seconds=2,
            )
        )
        self.assertFalse(outcomes[0].succeeded)
        self.assertEqual(len(outcomes[0].errors), 1)
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0].url.host, "crt.sh")

    def test_unknown_source_is_rejected_before_network(self) -> None:
        with self.assertRaises(ValueError):
            asyncio.run(collect_passive_sources(self.scope, source_names=("arbitrary",)))


if __name__ == "__main__":
    unittest.main()
