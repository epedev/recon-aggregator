# Recon Aggregator

Recon Aggregator is a local-first, scope-gated reconnaissance tool for **authorized security assessments**. It collects passive subdomain observations, performs limited HTTP(S) probing, discovers in-scope JavaScript assets, records heuristic technology fingerprints, compares successive runs, exports a JSON report, and optionally triages stored reports using a local Ollama model.

The workflow is built around a validated YAML scope file and a local SQLite database. The six CLI commands are `enum`, `probe`, `js`, `diff`, `report`, and `triage`.

> **Important:** Passive enumeration and active probing are different operations. `enum` queries public data providers without contacting discovered hosts. `probe` and `js` make HTTP(S) requests to target hosts. Only use them when the relevant assets are explicitly authorized for testing.

## What it does

| Command | Purpose | Network activity |
| --- | --- | --- |
| `recon enum` | Collect subdomain candidates from configured passive data providers, validate them against scope, and store approved assets. | Requests only to the fixed provider APIs. Discovered hostnames are not resolved or contacted. |
| `recon probe` | Send a bounded `GET /` request to each selected in-scope host; record HTTP status, page title, server header, TLS details, and technology matches. | HTTP or HTTPS to the target host on port 80 or 443. |
| `recon js` | Fetch each selected host's root page, extract `<script src>` URLs, and fetch only scripts whose hostnames are in the current scope. Scan fetched JavaScript for candidate strings and endpoint paths. | HTTP or HTTPS to in-scope page and script hosts on port 80 or 443. |
| `recon diff` | Compare the latest two enumeration runs and the latest two probe runs for a program. | No network requests. |
| `recon report` | Export the stored inventory, latest probe and JavaScript results, and run differences as JSON. | No network requests. |
| `recon triage` | Categorize and analyze a program's stored report using a local Ollama model (`md`, `json`, or static `html`). | Localhost only (`127.0.0.1` / `localhost` Ollama API); zero target requests. |

This is not a vulnerability scanner, exploit framework, port scanner, brute-force tool, authentication tester, general-purpose crawler, or JavaScript execution environment.

## Scope configuration

By default, a program's scope file is loaded from:

```text
scopes/<program>/scope.yaml
```

A scope file has this structure:

```yaml
program: example-corp
in_scope:
  - example.com
  - "*.example.com"
out_scope:
  - jira.example.com
  - status.example.com
```

The checked-in `scopes/example-corp/scope.yaml` uses the reserved `example.com` documentation domain. It is a format example only. Replace it with assets explicitly authorized by the relevant program before running the tool.

### Scope matching rules

- Exact entries match only the specified hostname.
- A leftmost wildcard such as `*.example.com` matches one or more labels below `example.com`, including nested subdomains. It does not match the apex `example.com`; add the apex separately when authorized.
- `out_scope` takes precedence over `in_scope`, including when an allow wildcard also matches.
- Only a single leading `*.` wildcard is accepted. URLs, paths, ports, IP addresses, malformed hostnames, and other wildcard forms are rejected.
- Hostnames are normalized to lowercase ASCII; internationalized names are converted to IDNA, and one trailing DNS dot is removed before matching.
- The `program` value must match `--program`. Unknown YAML keys, duplicate mapping keys, invalid rule types, and an empty `in_scope` list are rejected.
- Scope files must be regular, non-symlink files no larger than 1 MiB and are parsed with a safe YAML loader.

A SHA-256 fingerprint of the normalized scope rules is stored with each run. The fingerprint identifies the rules used for that run; it does not itself establish authorization.

## Requirements and installation

- Python 3.11 or newer
- `httpx` and `PyYAML` (installed from `pyproject.toml`)

Clone or extract the repository, then install it in a virtual environment:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

The installation creates the `recon` command. You can also run it as a Python module (useful if `/usr/bin/recon` from `lam-runtime` is on your `PATH`):

```bash
python3 -m recon_aggregator --help
```

Create a scope file for your authorized program before running a command. For example, create `scopes/acme/scope.yaml` and replace the documentation hostname below with the exact domains covered by your authorization:

```yaml
program: acme
in_scope:
  - example.org
  - "*.example.org"
out_scope:
  - staging.example.org
```

The folder name and `program` field should use the same program slug passed to `--program`.

## Command-line usage

### 1. Passive enumeration

```bash
recon enum --program example-corp
```

Select individual sources when needed:

```bash
recon enum --program example-corp --sources crt.sh certspotter
```

Available passive sources:

| Source | Provider | Notes |
| --- | --- | --- |
| `crt.sh` | `crt.sh` Certificate Transparency search | Certificate names can be historical; wildcard certificate entries are discarded as hostnames. |
| `certspotter` | Cert Spotter / SSLMate API | Pagination has a 20-page safety cap. |
| `hackertarget` | HackerTarget Host Search API | Free-tier quotas and result limits may apply. |

The tool uses fixed HTTPS API origins; provider URLs are not configurable from the CLI. Requests do not follow redirects, response bodies are limited to 20 MiB, and transient failures/timeouts receive bounded retries. Each raw candidate is normalized and checked against scope before it is merged, deduplicated, or stored. Out-of-scope and malformed observations are counted, not added to the passive asset inventory.

If at least one selected provider succeeds, the run is retained even when another provider fails. The run is marked partial when a provider reports errors or warnings. If every selected provider fails, the run is recorded as failed and the command exits non-zero. Provider data can be incomplete or historical; it does not prove that a hostname is currently live.

Optional API keys can be supplied through environment variables:

```bash
export CERTSPOTTER_API_KEY="your-certspotter-key"
export HACKERTARGET_API_KEY="your-hackertarget-key"
```

The tool reads these variables directly from the process environment. Without keys, provider evaluation/free-tier limits apply.

### 2. HTTP(S) probing

```bash
recon probe --program example-corp
```

By default, this uses the in-scope assets from the program's latest enumeration run. To select specific hosts explicitly:

```bash
recon probe \
  --program example-corp \
  --hosts app.example.com,api.example.com \
  --scheme https \
  --max-concurrent 4 \
  --timeout 10
```

The probe performs a `GET /` request. It does not crawl links or test additional paths. The default scheme is HTTPS; HTTP is also available. Only standard HTTP and HTTPS ports (80 and 443) are allowed.

Probe safeguards and collection limits:

- The current scope file is loaded and checked before DNS resolution and checked again immediately before opening the target connection.
- DNS results are checked for globally routable addresses. The host is refused if any returned address is non-public or special-purpose.
- The connection is made to a selected, pinned IP address while the original hostname is retained for the HTTP `Host` header and TLS hostname verification.
- Redirects are not followed automatically.
- The response body is capped at 1 MiB and the in-memory response header collection is capped at 50 headers.
- Concurrency is bounded from 1 to 10 hosts (default: 8).

The stored probe record includes summary metadata such as status, title, server header, selected TLS certificate fields, and TLS version. Raw response bodies and the complete response-header set are not stored in the SQLite probe tables.

### 3. JavaScript asset discovery

```bash
recon js --program example-corp
```

By default, the command uses the program's latest enumeration assets. It fetches each selected host's root page, extracts `script` elements with a `src` attribute, and normalizes the discovered URLs. It then checks each script hostname against the current scope before fetching it.

To provide an explicit host list:

```bash
recon js \
  --program example-corp \
  --hosts app.example.com \
  --scheme https \
  --timeout 10
```

Only in-scope script hosts are fetched. Out-of-scope script references are recorded as metadata with `fetched: false`; their JavaScript is not requested. JavaScript is not executed. Fetched script content is processed in memory and is not stored as source code. The database records metadata such as the URL, fetch outcome, HTTP status, SHA-256 digest, and byte count.

The candidate scanner looks for a limited set of recognizable token patterns, high-entropy values assigned to key-like names, and quoted paths beginning with `/api`, `/internal`, or `/admin`. Candidate previews are redacted and bounded. Findings are **unverified triage candidates**, not proof of exposed credentials, usable secrets, or accessible endpoints. Manual review is required.

### 4. Compare runs

```bash
recon diff --program example-corp
```

The command compares the two most recent enumeration runs and the two most recent probe runs for the program:

- Enumeration comparison reports hosts newly observed, hosts not seen in the latest snapshot, and the count of unchanged hosts.
- Probe comparison reports HTTP status-code changes for hosts present in both probe runs and technology fingerprint additions/removals.

A hostname that is “not seen” in the latest passive snapshot is not necessarily decommissioned or unreachable. Provider coverage changes, transient source failures, and scope edits can affect the comparison. Enumeration diffs compare stored snapshots; they do not determine whether an asset remains authorized today.

### 5. Export a JSON report

Write the report to a file:

```bash
recon report --program example-corp --format json --output report.json
```

Or print it to standard output:

```bash
recon report --program example-corp
```

The current report schema is version 1. It includes the program's stored asset inventory, the latest probe run and technology matches, the latest JavaScript discovery run and candidates, and the enumeration/probe differences.

**Historical-data note:** the report includes assets recorded across the program's stored enumeration runs. It does not reload the current scope file and re-authorize every historical row before export. A hostname that was in scope during an earlier run may no longer be authorized. Review reports against the current program scope before using or sharing them.

### 6. Local AI triage (Ollama)

Analyze and categorize a program's stored report using a local Ollama instance (`http://127.0.0.1:11434`):

```bash
recon triage --program example-corp --model llama3.1
```

Export a self-contained static HTML report (XSS-escaped, opened directly in a browser with no web server):

```bash
recon triage --program example-corp --model llama3.1 --format html --output triage.html
```

Or export structured JSON:

```bash
recon triage --program example-corp --model llama3.1 --format json --output triage.json
```

`recon triage` is strictly read-only over the stored M5 report. It refuses non-local Ollama URLs (only `127.0.0.1`, `localhost`, and `::1` are allowed) so program data never leaves your machine, and it never contacts target hosts or verifies candidate secrets.

## Common options and defaults

| Option | Commands | Default / behavior |
| --- | --- | --- |
| `--program` | All commands | Required program slug. |
| `--scope-file PATH` | `enum`, `probe`, `js` | `scopes/<program>/scope.yaml`. The file's `program` must match `--program`. |
| `--database PATH` | All commands | `RECON_DATABASE_PATH`, then `RECON_DB_PATH`, then `data/recon.sqlite3`. |
| `--sources SOURCE [...]` | `enum` | `crt.sh certspotter hackertarget`. |
| `--timeout SECONDS` | `enum`, `probe`, `js`, `triage` | 25s (`enum`), 10s (`probe`, `js`), 120s (`triage`). |
| `--hosts HOST,...` | `probe`, `js` | Latest enumeration assets when omitted. |
| `--scheme {http,https}` | `probe`, `js` | `https`. |
| `--max-concurrent N` | `probe` | 8; allowed range is 1–10. |
| `--format json` | `report` | JSON only. |
| `--format {md,json,html}` | `triage` | `md`. |
| `--model MODEL` | `triage` | `llama3.1`. |
| `--ollama-url URL` | `triage` | `http://127.0.0.1:11434` (localhost/loopback only). |
| `--output PATH` | `report`, `triage` | Standard output when omitted. |

Use `recon <command> --help` for command-specific usage.

## SQLite storage

The default database is `data/recon.sqlite3`. It is separate from any PostgreSQL service or starter schema in a surrounding environment. The database stores:

- **Runs:** program, command, timestamps, run status, scope fingerprint, provider statistics, and filtering counts.
- **Assets:** normalized in-scope hostnames, discovery-source provenance, and first/last observed timestamps.
- **Probes:** HTTP result metadata and selected TLS certificate details.
- **Probe technologies:** heuristic technology names, optional versions, and bounded evidence strings.
- **JavaScript assets:** script URL/hostname, scope decision, fetch result, digest, and size.
- **JavaScript candidates:** candidate type, matching rule, redacted preview, and an unverified flag.

The SQLite database is created locally. Where supported by the platform, the database file is set to owner read/write permissions (`0600`); a newly created data directory uses owner-only permissions. The repository's `.gitignore` excludes the default `data/` directory and SQLite database files.

Treat the database and exported reports as assessment data. They can contain target hostnames, script URLs, technology observations, and historical program inventory. Do not commit or distribute them unless the program's rules and your authorization allow it.

### Current scope versus stored history

The current scope file is authoritative for new active requests: `probe` and each JavaScript fetch re-check scope before connecting. Stored inventory and reports are historical records tied to the scope fingerprint recorded at run time. Editing or narrowing a scope file does not automatically delete old database rows or rewrite old reports.

## Project layout

```text
Recon-aggregator/
├── pyproject.toml
├── README.md
├── scopes/
│   └── example-corp/
│       └── scope.yaml
├── recon_aggregator/
│   ├── cli.py            # CLI commands and argument handling
│   ├── scope.py          # Scope parsing, normalization, and matching
│   ├── sources.py        # Passive provider clients and parsers
│   ├── filtering.py      # Scope gate before merge/storage
│   ├── runner.py         # Passive enumeration workflow
│   ├── probe.py          # HTTP(S), DNS validation, and IP pinning
│   ├── orchestrator.py   # Bounded concurrent probing
│   ├── fingerprints.py   # Heuristic technology fingerprints
│   ├── jsdiscovery.py    # Script extraction and candidate scanning
│   ├── diffing.py        # Run comparisons
│   ├── report.py         # JSON report generation
│   ├── triage.py         # Local Ollama AI triage (md/json/static html)
│   └── store.py          # SQLite schema and persistence
└── tests/                # unittest coverage
```

## Run the tests

The test suite uses Python's standard `unittest` framework (and also runs under `pytest`):

```bash
python3 -m unittest discover -s tests -v
```

The tests cover scope parsing and matching, provider parsing/retries, filtering and SQLite persistence, HTTP probing safeguards, bounded concurrency, JavaScript discovery, run diffs, report export, local AI triage, and CLI integration.

## Operational cautions

1. **Authorization is external to the tool.** A syntactically valid scope file is not proof of permission. Confirm the exact program scope and testing rules before use.
2. **Separate passive and active stages.** `enum` contacts only the listed provider APIs. `probe` and `js` contact target infrastructure and can appear in target logs.
3. **Scope changes do not erase history.** Re-check the current program scope when reviewing old assets, diffs, or reports.
4. **Provider data is imperfect.** Passive results may be stale, incomplete, duplicated, or unavailable due to quotas and provider outages.
5. **Heuristics need human validation.** Technology fingerprints and JavaScript candidates can produce false positives and should not be treated as verified security findings.
6. 
