"""Command-line interface for Recon Aggregator (M1–M5)."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path
from typing import Sequence

from recon_aggregator.diffing import ProgramDiff, diff_program
from recon_aggregator.jsdiscovery import discover_js_from_probe
from recon_aggregator.models import SOURCE_NAMES
from recon_aggregator.orchestrator import probe_many
from recon_aggregator.probe import ProbeError, ProbeResult, SkippedHost, probe_host
from recon_aggregator.report import build_report, export_json
from recon_aggregator.runner import EnumerationRun, enumerate_scope
from recon_aggregator.scope import Scope, ScopeError, validate_program_name
from recon_aggregator.store import JSAssetInput, SQLiteStore, StoreError
from recon_aggregator.triage import (
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OLLAMA_URL,
    TriageError,
    format_triage_html,
    format_triage_markdown,
    run_ollama_triage,
)


def _positive_float(value: str) -> float:
    try:
        result = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive number") from exc
    if result <= 0:
        raise argparse.ArgumentTypeError("must be a positive number")
    return result


def _positive_int(value: str) -> int:
    try:
        result = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be an integer") from exc
    if result < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return result


def _concurrency_int(value: str) -> int:
    result = _positive_int(value)
    if result > 10:
        raise argparse.ArgumentTypeError("must be at most 10")
    return result


def _default_db_path() -> Path:
    return Path(os.environ.get("RECON_DATABASE_PATH") or os.environ.get("RECON_DB_PATH") or "data/recon.sqlite3")


def _add_common_program_args(subparser: argparse.ArgumentParser, *, include_scope: bool = True) -> None:
    subparser.add_argument(
        "--program",
        required=True,
        help="program slug; scope defaults to scopes/<program>/scope.yaml",
    )
    if include_scope:
        subparser.add_argument(
            "--scope-file",
            type=Path,
            help="explicit YAML scope file (its program field must match --program)",
        )
    subparser.add_argument(
        "--database",
        type=Path,
        default=_default_db_path(),
        help="local SQLite path (default: RECON_DATABASE_PATH or data/recon.sqlite3)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recon",
        description="Local-first, scope-gated reconnaissance aggregator CLI.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    enum_parser = commands.add_parser(
        "enum",
        help="collect passive subdomain candidates, scope-filter, and store them in SQLite",
    )
    _add_common_program_args(enum_parser)
    enum_parser.add_argument(
        "--sources",
        nargs="+",
        choices=SOURCE_NAMES,
        default=SOURCE_NAMES,
        metavar="SOURCE",
        help=f"passive sources to query (default: {' '.join(SOURCE_NAMES)})",
    )
    enum_parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=25.0,
        metavar="SECONDS",
        help="per-request timeout (default: 25)",
    )

    probe_parser = commands.add_parser(
        "probe",
        help="actively probe in-scope HTTP(S) hosts with SSRF pinning and fingerprinting",
    )
    _add_common_program_args(probe_parser)
    probe_parser.add_argument(
        "--hosts",
        help="comma-separated hostnames (defaults to latest enum run's in-scope assets)",
    )
    probe_parser.add_argument(
        "--scheme",
        choices=("http", "https"),
        default="https",
        help="probe scheme (default: https)",
    )
    probe_parser.add_argument(
        "--max-concurrent",
        type=_concurrency_int,
        default=8,
        help="maximum parallel probes, 1-10 (default: 8)",
    )
    probe_parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=10.0,
        metavar="SECONDS",
        help="per-host timeout in seconds (default: 10)",
    )

    js_parser = commands.add_parser(
        "js",
        help="extract <script src> assets from probed hosts, re-gate scope, and find candidates",
    )
    _add_common_program_args(js_parser)
    js_parser.add_argument(
        "--hosts",
        help="comma-separated hostnames (defaults to latest enum run's in-scope assets)",
    )
    js_parser.add_argument(
        "--scheme",
        choices=("http", "https"),
        default="https",
        help="scheme for target pages (default: https)",
    )
    js_parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=10.0,
        metavar="SECONDS",
        help="per-request timeout in seconds (default: 10)",
    )

    diff_parser = commands.add_parser(
        "diff",
        help="compare a program's two most recent enum and probe runs",
    )
    _add_common_program_args(diff_parser, include_scope=False)

    report_parser = commands.add_parser(
        "report",
        help="export a structured JSON report for downstream triage",
    )
    _add_common_program_args(report_parser, include_scope=False)
    report_parser.add_argument(
        "--format",
        choices=("json",),
        default="json",
        help="export format (default: json)",
    )
    report_parser.add_argument(
        "--output",
        type=Path,
        help="optional output file path (defaults to stdout)",
    )

    triage_parser = commands.add_parser(
        "triage",
        help="categorize and analyze a program report using local Ollama AI",
    )
    _add_common_program_args(triage_parser, include_scope=False)
    triage_parser.add_argument(
        "--model",
        default=DEFAULT_OLLAMA_MODEL,
        help=f"local Ollama model name (default: {DEFAULT_OLLAMA_MODEL})",
    )
    triage_parser.add_argument(
        "--ollama-url",
        default=DEFAULT_OLLAMA_URL,
        help=f"local Ollama base URL (default: {DEFAULT_OLLAMA_URL})",
    )
    triage_parser.add_argument(
        "--format",
        choices=("md", "json", "html"),
        default="md",
        help="output format (default: md)",
    )
    triage_parser.add_argument(
        "--output",
        type=Path,
        help="optional output file path (defaults to stdout)",
    )
    triage_parser.add_argument(
        "--timeout",
        type=_positive_float,
        default=120.0,
        metavar="SECONDS",
        help="Ollama request timeout in seconds (default: 120)",
    )

    return parser


def _parse_hosts(value: str | None) -> list[str] | None:
    if value is None:
        return None
    hosts = list(dict.fromkeys(host.strip() for host in value.split(",") if host.strip()))
    if not hosts:
        raise ValueError("--hosts must contain at least one hostname")
    return hosts


def _print_enum_run(scope: Scope, scope_path: Path, run: EnumerationRun) -> None:
    print(f"Recon Aggregator · M1 passive enum · {scope.program}")
    print(f"Run: {run.stored.run_id}  |  status: {run.stored.status}")
    print(f"Scope: {scope_path}  |  SHA-256: {scope.sha256}")
    print("\nSources:")
    for outcome in run.outcomes:
        state = "ok" if outcome.succeeded and not outcome.errors else (
            "partial" if outcome.succeeded else "failed"
        )
        print(
            f"  {outcome.name}: {state}; {outcome.requests_succeeded} request(s) succeeded; "
            f"{outcome.observations} raw observation(s)"
        )
        for error in outcome.errors:
            print(f"    error: {error}", file=sys.stderr)
        for warning in outcome.warnings:
            print(f"    warning: {warning}", file=sys.stderr)

    print(f"\nIn-scope subdomains ({len(run.enumeration.assets)}):")
    if run.enumeration.assets:
        for asset in run.enumeration.assets:
            print(f"  {asset.hostname}\t[{', '.join(asset.sources)}]")
    else:
        print("  (none)")

    print(
        "\nDiscarded observations: "
        f"{run.enumeration.out_of_scope_observations} out of scope, "
        f"{run.enumeration.invalid_observations} malformed/non-hostname"
    )
    print(f"SQLite: {run.stored.database_path}")
    print("No candidate hostname was resolved or contacted; no active probing was performed.")


def _print_probe_summary(outcomes: Sequence[ProbeResult | SkippedHost], persisted_count: int) -> None:
    skipped = sum(isinstance(outcome, SkippedHost) for outcome in outcomes)
    probed = sum(
        isinstance(outcome, ProbeResult)
        and outcome.status is not None
        and outcome.error is None
        for outcome in outcomes
    )
    failed = len(outcomes) - skipped - probed
    failed += max(0, len(outcomes) - persisted_count)

    print("Probe summary")
    print("-------------")
    print(f"Probed:  {probed}")
    print(f"Skipped: {skipped}")
    print(f"Failed:  {failed}")


def _print_diff(diff: ProgramDiff) -> None:
    print(f"Recon Aggregator · M4 diff · {diff.program}")
    print("\nEnumeration diff:")
    if diff.enum_diff.latest_run_id is None:
        print("  No enum runs found.")
    else:
        print(f"  Latest run:   {diff.enum_diff.latest_run_id}")
        print(f"  Previous run: {diff.enum_diff.previous_run_id or '(none)'}")
        print(f"  New hosts ({len(diff.enum_diff.new_hosts)}):")
        for h in diff.enum_diff.new_hosts:
            print(f"    + {h}")
        print(f"  Not seen this run ({len(diff.enum_diff.not_seen_hosts)}):")
        for h in diff.enum_diff.not_seen_hosts:
            print(f"    - {h}")
        print(f"  Unchanged: {diff.enum_diff.unchanged_count}")

    print("\nProbe diff:")
    if diff.probe_diff.latest_run_id is None or diff.probe_diff.previous_run_id is None:
        print("  Need at least two probe runs to diff.")
    else:
        print(f"  Status changes ({len(diff.probe_diff.status_changes)}):")
        for sc in diff.probe_diff.status_changes:
            print(f"    {sc.hostname} ({sc.scheme}): {sc.previous_status} -> {sc.current_status}")
        print(f"  Tech stack changes ({len(diff.probe_diff.tech_changes)}):")
        for tc in diff.probe_diff.tech_changes:
            print(f"    {tc.hostname}: +{list(tc.added)} -{list(tc.removed)}")


def run_cli(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        program = validate_program_name(args.program)
        if args.command == "enum":
            scope_path = args.scope_file or Path("scopes") / program / "scope.yaml"
            scope = Scope.load(scope_path, expected_program=program)
            run = asyncio.run(
                enumerate_scope(
                    scope,
                    database_path=args.database,
                    source_names=tuple(args.sources),
                    timeout_seconds=args.timeout,
                )
            )
            _print_enum_run(scope, scope_path, run)
            return 0 if any(outcome.succeeded for outcome in run.outcomes) else 1

        if args.command == "probe":
            scope_path = args.scope_file or Path("scopes") / program / "scope.yaml"
            scope = Scope.load(scope_path, expected_program=program)
            explicit_hosts = _parse_hosts(args.hosts)
            with SQLiteStore(args.database) as store:
                if explicit_hosts is None:
                    enum_run_id = store.latest_enum_run_id(program)
                    if enum_run_id is None:
                        raise ValueError(
                            f"No enum run found for program {program!r}; run enum first or pass --hosts"
                        )
                    hosts = store.latest_enum_hosts(program, enum_run_id)
                else:
                    hosts = explicit_hosts

                run_id = store.create_command_run(scope, command="probe")
                outcomes = probe_many(
                    hosts,
                    scope_path=scope_path,
                    expected_program=program,
                    scheme=args.scheme,
                    timeout=args.timeout,
                    max_concurrent=args.max_concurrent,
                )
                persisted = store.persist_probes(run_id, outcomes)
            _print_probe_summary(outcomes, persisted)
            return 0

        if args.command == "js":
            scope_path = args.scope_file or Path("scopes") / program / "scope.yaml"
            scope = Scope.load(scope_path, expected_program=program)
            explicit_hosts = _parse_hosts(args.hosts)
            with SQLiteStore(args.database) as store:
                if explicit_hosts is None:
                    hosts = store.latest_enum_hosts(program)
                    if not hosts:
                        raise ValueError(
                            f"No enum hosts found for program {program!r}; run enum first or pass --hosts"
                        )
                else:
                    hosts = explicit_hosts

                run_id = store.create_command_run(scope, command="js")
                all_records: list[JSAssetInput] = []
                for host in hosts:
                    try:
                        res = probe_host(
                            host,
                            scope_path=scope_path,
                            expected_program=program,
                            scheme=args.scheme,
                            timeout=args.timeout,
                        )
                    except ProbeError:
                        continue
                    all_records.extend(
                        discover_js_from_probe(
                            res,
                            scope_path=scope_path,
                            expected_program=program,
                            timeout=args.timeout,
                        )
                    )
                persisted = store.persist_js_assets(run_id, all_records)
            print(f"JS discovery complete: {persisted} asset record(s) persisted.")
            return 0

        if args.command == "diff":
            with SQLiteStore(args.database) as store:
                diff = diff_program(store.connection, program)
            _print_diff(diff)
            return 0

        if args.command == "report":
            with SQLiteStore(args.database) as store:
                payload = export_json(build_report(store.connection, program))
            if args.output:
                args.output.write_text(payload + "\n", encoding="utf-8")
            else:
                print(payload)
            return 0

        if args.command == "triage":
            with SQLiteStore(args.database) as store:
                report = build_report(store.connection, program)
            triage = run_ollama_triage(
                report,
                model=args.model,
                ollama_url=args.ollama_url,
                timeout_seconds=args.timeout,
            )
            if args.format == "json":
                rendered = export_json(triage)
            elif args.format == "html":
                rendered = format_triage_html(triage)
            else:
                rendered = format_triage_markdown(triage)
            if args.output:
                args.output.write_text(rendered + "\n", encoding="utf-8")
                print(f"Triage written to {args.output}")
            else:
                print(rendered)
            return 0

        parser.error(f"unsupported command: {args.command}")
        return 2

    except ScopeError as exc:
        print(f"Refusing to proceed: {exc}", file=sys.stderr)
        return 2
    except (StoreError, TriageError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2


def main() -> None:
    raise SystemExit(run_cli())
