"""Read-only AI triage over M5 JSON reports using a local Ollama instance."""

from __future__ import annotations

import html
import json
from typing import Any
from urllib.parse import urlsplit

import httpx


DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
DEFAULT_OLLAMA_MODEL = "llama3.1"
_MAX_REPORT_CHARS = 120_000
_MAX_OLLAMA_RESPONSE_BYTES = 2 * 1024 * 1024


class TriageError(RuntimeError):
    """Raised when local AI triage cannot run or returns an unusable response."""


def _validate_local_ollama_url(base_url: str) -> str:
    parsed = urlsplit(base_url.rstrip("/"))
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise TriageError(f"Invalid Ollama URL: {base_url!r}")
    if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise TriageError(
            f"Refusing non-local Ollama host {parsed.hostname!r}; "
            "recon triage only sends program data to localhost/127.0.0.1"
        )
    return f"{parsed.scheme}://{parsed.netloc}"


def _compact_report_for_prompt(report: dict[str, Any]) -> str:
    """Serialize report concisely within prompt bounds."""
    compact = {
        "program": report.get("program"),
        "asset_count": len(report.get("assets", [])),
        "assets": [a.get("hostname") for a in report.get("assets", [])[:200]],
        "probes": [
            {
                "hostname": p.get("hostname"),
                "scheme": p.get("scheme"),
                "status_code": p.get("status_code"),
                "title": p.get("title"),
                "server_header": p.get("server_header"),
                "technologies": [
                    f"{t.get('technology')} {t.get('version') or ''}".strip()
                    for t in p.get("technologies", [])
                ],
                "error": p.get("error"),
            }
            for p in report.get("probes", [])[:150]
            if not p.get("skipped")
        ],
        "js_assets": [
            {
                "source_hostname": j.get("source_hostname"),
                "js_url": j.get("js_url"),
                "in_scope": j.get("in_scope"),
                "candidates": j.get("candidates", []),
            }
            for j in report.get("js_assets", [])[:100]
            if j.get("candidates") or j.get("in_scope")
        ],
        "diff": report.get("diff", {}),
    }
    text = json.dumps(compact, separators=(",", ":"))
    if len(text) > _MAX_REPORT_CHARS:
        text = text[:_MAX_REPORT_CHARS] + "...(truncated)"
    return text


def build_triage_prompt(report: dict[str, Any]) -> str:
    """Build a read-only categorization & triage prompt from an M5 report."""
    payload = _compact_report_for_prompt(report)
    return (
        "You are a security researcher triaging an authorized reconnaissance JSON report.\n"
        "Analyze ONLY the provided data. Do not suggest attacking out-of-scope hosts.\n"
        "Return a JSON object with these exact keys:\n"
        '- "summary": short 2-3 sentence overview of the attack surface\n'
        '- "high_interest_targets": list of {"hostname": str, "category": str, "reason": str} '
        "(prioritize admin/login/api panels, 401/403/500 statuses, interesting titles)\n"
        '- "tech_stack_observations": list of {"technology": str, "notes": str}\n'
        '- "js_and_endpoint_leads": list of {"source_hostname": str, "lead": str, "note": str}\n'
        '- "diff_highlights": list of short strings summarizing new/changed items\n\n'
        f"REPORT JSON:\n{payload}\n"
    )


def run_ollama_triage(
    report: dict[str, Any],
    *,
    model: str = DEFAULT_OLLAMA_MODEL,
    ollama_url: str = DEFAULT_OLLAMA_URL,
    timeout_seconds: float = 120.0,
    transport: httpx.BaseTransport | None = None,
) -> dict[str, Any]:
    """Send an M5 report to a local Ollama instance and return structured triage."""
    base = _validate_local_ollama_url(ollama_url)
    endpoint = f"{base}/api/generate"
    prompt = build_triage_prompt(report)

    try:
        with httpx.Client(
            timeout=httpx.Timeout(timeout_seconds, connect=5.0),
            follow_redirects=False,
            trust_env=False,
            transport=transport,
        ) as client:
            response = client.post(
                endpoint,
                json={
                    "model": model,
                    "prompt": prompt,
                    "format": "json",
                    "stream": False,
                },
            )
            response.raise_for_status()
            if len(response.content) > _MAX_OLLAMA_RESPONSE_BYTES:
                raise TriageError("Ollama response exceeded 2 MiB safety limit")
            data = response.json()
    except httpx.ConnectError as exc:
        raise TriageError(
            f"Could not connect to local Ollama at {base}. "
            "Make sure Ollama is running (e.g. `ollama serve`)."
        ) from exc
    except httpx.TimeoutException as exc:
        raise TriageError(f"Ollama request timed out after {timeout_seconds}s") from exc
    except httpx.HTTPStatusError as exc:
        raise TriageError(f"Ollama returned HTTP {exc.response.status_code}") from exc
    except (httpx.RequestError, ValueError) as exc:
        raise TriageError(f"Ollama request failed: {exc}") from exc

    raw_response = data.get("response", "")
    if not isinstance(raw_response, str) or not raw_response.strip():
        raise TriageError("Ollama returned an empty response")

    parsed: dict[str, Any]
    try:
        loaded = json.loads(raw_response)
        if isinstance(loaded, dict):
            parsed = loaded
        else:
            parsed = {"summary": raw_response.strip()}
    except json.JSONDecodeError:
        parsed = {"summary": raw_response.strip()}

    return {
        "program": report.get("program"),
        "model": model,
        "summary": parsed.get("summary", ""),
        "high_interest_targets": parsed.get("high_interest_targets", []),
        "tech_stack_observations": parsed.get("tech_stack_observations", []),
        "js_and_endpoint_leads": parsed.get("js_and_endpoint_leads", []),
        "diff_highlights": parsed.get("diff_highlights", []),
    }


def format_triage_markdown(triage: dict[str, Any]) -> str:
    """Render structured AI triage as Markdown."""
    lines = [
        f"# AI Recon Triage — {triage.get('program', 'unknown')}",
        f"*Model: `{triage.get('model', '')}` (local Ollama)*",
        "",
        "## Summary",
        str(triage.get("summary") or "(none)"),
        "",
        "## High-Interest Targets",
    ]
    targets = triage.get("high_interest_targets") or []
    if targets:
        for item in targets:
            if isinstance(item, dict):
                lines.append(
                    f"- **{item.get('hostname', '?')}** [{item.get('category', 'general')}]: "
                    f"{item.get('reason', '')}"
                )
            else:
                lines.append(f"- {item}")
    else:
        lines.append("- (none)")

    lines.extend(["", "## Tech Stack Observations"])
    techs = triage.get("tech_stack_observations") or []
    if techs:
        for item in techs:
            if isinstance(item, dict):
                lines.append(f"- **{item.get('technology', '?')}**: {item.get('notes', '')}")
            else:
                lines.append(f"- {item}")
    else:
        lines.append("- (none)")

    lines.extend(["", "## JS & Endpoint Leads (Unverified)"])
    leads = triage.get("js_and_endpoint_leads") or []
    if leads:
        for item in leads:
            if isinstance(item, dict):
                lines.append(
                    f"- **{item.get('source_hostname', '?')}** `{item.get('lead', '')}` — "
                    f"{item.get('note', '')}"
                )
            else:
                lines.append(f"- {item}")
    else:
        lines.append("- (none)")

    lines.extend(["", "## Diff Highlights"])
    diffs = triage.get("diff_highlights") or []
    if diffs:
        for item in diffs:
            lines.append(f"- {item}")
    else:
        lines.append("- (none)")

    return "\n".join(lines)


def format_triage_html(triage: dict[str, Any]) -> str:
    """Render a self-contained static HTML report (XSS-escaped, no web server needed)."""
    e = html.escape
    program = e(str(triage.get("program", "unknown")))
    model = e(str(triage.get("model", "")))
    summary = e(str(triage.get("summary") or "(none)"))

    def _render_list(items: list[Any], formatter: Any) -> str:
        if not items:
            return "<li><em>(none)</em></li>"
        return "\n".join(f"<li>{formatter(item)}</li>" for item in items)

    targets_html = _render_list(
        triage.get("high_interest_targets") or [],
        lambda x: (
            f"<strong>{e(str(x.get('hostname', '?')))}</strong> "
            f"<span class='badge'>{e(str(x.get('category', 'general')))}</span> — "
            f"{e(str(x.get('reason', '')))}"
            if isinstance(x, dict)
            else e(str(x))
        ),
    )
    techs_html = _render_list(
        triage.get("tech_stack_observations") or [],
        lambda x: (
            f"<strong>{e(str(x.get('technology', '?')))}</strong>: {e(str(x.get('notes', '')))}"
            if isinstance(x, dict)
            else e(str(x))
        ),
    )
    leads_html = _render_list(
        triage.get("js_and_endpoint_leads") or [],
        lambda x: (
            f"<strong>{e(str(x.get('source_hostname', '?')))}</strong> "
            f"<code>{e(str(x.get('lead', '')))}</code> — {e(str(x.get('note', '')))}"
            if isinstance(x, dict)
            else e(str(x))
        ),
    )
    diffs_html = _render_list(
        triage.get("diff_highlights") or [],
        lambda x: e(str(x)),
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>AI Recon Triage — {program}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 900px; margin: 2rem auto; padding: 0 1rem; background: #0f172a; color: #e2e8f0; line-height: 1.5; }}
    h1, h2 {{ color: #38bdf8; }}
    .meta {{ color: #94a3b8; font-size: 0.9rem; margin-bottom: 1.5rem; }}
    .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 1rem; }}
    .badge {{ background: #0284c7; color: #fff; padding: 0.1rem 0.45rem; border-radius: 4px; font-size: 0.8rem; }}
    code {{ background: #0f172a; padding: 0.1rem 0.35rem; border-radius: 4px; color: #fbbf24; }}
    ul {{ padding-left: 1.25rem; }}
    li {{ margin-bottom: 0.4rem; }}
  </style>
</head>
<body>
  <h1>AI Recon Triage &mdash; {program}</h1>
  <div class="meta">Local Ollama model: <code>{model}</code> &middot; Static offline report</div>
  <div class="card"><h2>Summary</h2><p>{summary}</p></div>
  <div class="card"><h2>High-Interest Targets</h2><ul>{targets_html}</ul></div>
  <div class="card"><h2>Tech Stack Observations</h2><ul>{techs_html}</ul></div>
  <div class="card"><h2>JS &amp; Endpoint Leads (Unverified)</h2><ul>{leads_html}</ul></div>
  <div class="card"><h2>Diff Highlights</h2><ul>{diffs_html}</ul></div>
</body>
</html>
"""
