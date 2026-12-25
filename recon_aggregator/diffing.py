"""M4: SQL set-difference comparison between successive enum and probe runs."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class EnumDiff:
    latest_run_id: str | None
    previous_run_id: str | None
    new_hosts: tuple[str, ...]
    not_seen_hosts: tuple[str, ...]
    unchanged_count: int


@dataclass(frozen=True, slots=True)
class StatusDelta:
    hostname: str
    scheme: str
    previous_status: int | None
    current_status: int | None


@dataclass(frozen=True, slots=True)
class TechDelta:
    hostname: str
    added: tuple[str, ...]
    removed: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProbeDiff:
    latest_run_id: str | None
    previous_run_id: str | None
    status_changes: tuple[StatusDelta, ...]
    tech_changes: tuple[TechDelta, ...]


@dataclass(frozen=True, slots=True)
class ProgramDiff:
    program: str
    enum_diff: EnumDiff
    probe_diff: ProbeDiff


def _latest_two_runs(
    connection: sqlite3.Connection,
    program: str,
    command: str,
) -> tuple[str | None, str | None]:
    rows = connection.execute(
        """
        SELECT id
        FROM runs
        WHERE program = ? AND command = ?
        ORDER BY started_at DESC, rowid DESC
        LIMIT 2
        """,
        (program, command),
    ).fetchall()
    latest = str(rows[0]["id"]) if len(rows) >= 1 else None
    previous = str(rows[1]["id"]) if len(rows) >= 2 else None
    return latest, previous


def diff_enum_runs(connection: sqlite3.Connection, program: str) -> EnumDiff:
    """Compare a program's two most recent enum runs using SQL EXCEPT."""
    latest_id, previous_id = _latest_two_runs(connection, program, "enum")
    if latest_id is None:
        return EnumDiff(None, None, (), (), 0)
    if previous_id is None:
        rows = connection.execute(
            """
            SELECT DISTINCT a.hostname
            FROM assets AS a
            JOIN run_assets AS ra ON ra.asset_id = a.id
            WHERE ra.run_id = ? AND a.in_scope = 1
            ORDER BY a.hostname
            """,
            (latest_id,),
        ).fetchall()
        return EnumDiff(latest_id, None, tuple(str(r["hostname"]) for r in rows), (), 0)

    new_rows = connection.execute(
        """
        SELECT a.hostname
        FROM assets AS a
        JOIN run_assets AS ra ON ra.asset_id = a.id
        WHERE ra.run_id = ? AND a.in_scope = 1
        EXCEPT
        SELECT a.hostname
        FROM assets AS a
        JOIN run_assets AS ra ON ra.asset_id = a.id
        WHERE ra.run_id = ? AND a.in_scope = 1
        ORDER BY 1
        """,
        (latest_id, previous_id),
    ).fetchall()

    missing_rows = connection.execute(
        """
        SELECT a.hostname
        FROM assets AS a
        JOIN run_assets AS ra ON ra.asset_id = a.id
        WHERE ra.run_id = ? AND a.in_scope = 1
        EXCEPT
        SELECT a.hostname
        FROM assets AS a
        JOIN run_assets AS ra ON ra.asset_id = a.id
        WHERE ra.run_id = ? AND a.in_scope = 1
        ORDER BY 1
        """,
        (previous_id, latest_id),
    ).fetchall()

    unchanged_row = connection.execute(
        """
        SELECT COUNT(*) AS cnt FROM (
            SELECT a.hostname
            FROM assets AS a
            JOIN run_assets AS ra ON ra.asset_id = a.id
            WHERE ra.run_id = ? AND a.in_scope = 1
            INTERSECT
            SELECT a.hostname
            FROM assets AS a
            JOIN run_assets AS ra ON ra.asset_id = a.id
            WHERE ra.run_id = ? AND a.in_scope = 1
        )
        """,
        (latest_id, previous_id),
    ).fetchone()

    return EnumDiff(
        latest_run_id=latest_id,
        previous_run_id=previous_id,
        new_hosts=tuple(str(r["hostname"]) for r in new_rows),
        not_seen_hosts=tuple(str(r["hostname"]) for r in missing_rows),
        unchanged_count=int(unchanged_row["cnt"]) if unchanged_row else 0,
    )


def diff_probe_runs(connection: sqlite3.Connection, program: str) -> ProbeDiff:
    """Compare status codes and tech stacks across a program's two most recent probe runs."""
    latest_id, previous_id = _latest_two_runs(connection, program, "probe")
    if latest_id is None or previous_id is None:
        return ProbeDiff(latest_id, previous_id, (), ())

    status_rows = connection.execute(
        """
        SELECT cur.hostname, cur.scheme,
               prev.status_code AS previous_status,
               cur.status_code AS current_status
        FROM probes AS cur
        JOIN probes AS prev
          ON prev.hostname = cur.hostname AND prev.scheme = cur.scheme
        WHERE cur.run_id = ? AND prev.run_id = ?
          AND cur.skipped = 0 AND prev.skipped = 0
          AND (cur.status_code IS NOT prev.status_code)
        ORDER BY cur.hostname, cur.scheme
        """,
        (latest_id, previous_id),
    ).fetchall()

    status_changes = tuple(
        StatusDelta(
            hostname=str(r["hostname"]),
            scheme=str(r["scheme"]),
            previous_status=r["previous_status"],
            current_status=r["current_status"],
        )
        for r in status_rows
    )

    def _tech_map(run_id: str) -> dict[str, set[str]]:
        rows = connection.execute(
            """
            SELECT p.hostname, pt.technology, pt.version
            FROM probe_technologies AS pt
            JOIN probes AS p ON p.id = pt.probe_id
            WHERE p.run_id = ? AND p.skipped = 0
            """,
            (run_id,),
        ).fetchall()
        mapping: dict[str, set[str]] = {}
        for r in rows:
            label = f"{r['technology']} {r['version']}".strip() if r["version"] else str(r["technology"])
            mapping.setdefault(str(r["hostname"]), set()).add(label)
        return mapping

    cur_techs = _tech_map(latest_id)
    prev_techs = _tech_map(previous_id)
    all_hosts = sorted(set(cur_techs) | set(prev_techs))
    tech_changes: list[TechDelta] = []
    for host in all_hosts:
        cur_set = cur_techs.get(host, set())
        prev_set = prev_techs.get(host, set())
        added = tuple(sorted(cur_set - prev_set))
        removed = tuple(sorted(prev_set - cur_set))
        if added or removed:
            tech_changes.append(TechDelta(hostname=host, added=added, removed=removed))

    return ProbeDiff(
        latest_run_id=latest_id,
        previous_run_id=previous_id,
        status_changes=status_changes,
        tech_changes=tuple(tech_changes),
    )


def diff_program(connection: sqlite3.Connection, program: str) -> ProgramDiff:
    """Compute enum and probe diffs for a program."""
    return ProgramDiff(
        program=program,
        enum_diff=diff_enum_runs(connection, program),
        probe_diff=diff_probe_runs(connection, program),
    )
