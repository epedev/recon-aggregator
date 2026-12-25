# Recon Aggregator — M1

A deliberately narrow, scope-first **passive subdomain enumerator** for bug-bounty and authorized assessment programs. M1 accepts a YAML scope file, queries public data sources, filters every hostname before deduplication/storage/output, and records only approved hostnames in a local SQLite database.

**This M1 does not resolve DNS, make HTTP/HTTPS requests to discovered hosts, probe ports, crawl JavaScript, or diff runs.** Its only network requests are HTTPS calls to the fixed public data-source APIs listed below. A source provider will receive the in-scope root hostname in its query. Use the tool only for a program and scope you are authorized to assess.

## Scope is the first gate

Default scope path: `scopes/<program>/scope.yaml`. The file must declare the same `program` slug passed to the CLI.

```yaml
program: example-corp
in_scope:
  - example.com
  - "*.example.com"
out_scope:
  - jira.example.com
  - status.example.com
```

The checked-in `example-corp` scope uses the reserved `example.com` documentation domain. Replace it with a program's explicitly authorized scope before use; do not treat the sample as authorization.

Scope rules are hostname-only:

- An exact rule such as `api.example.com` matches only that canonical hostname.
- A leftmost wildcard such as `*.example.com` matches one or more labels beneath the base (`a.example.com`, `a.b.example.com`) but **does not** match the apex `example.com`. List the apex separately if authorized.
- `out_scope` always wins over `in_scope`, including when a wildcard allow rule also matches.
- Only a single leading `*.` wildcard is accepted. URLs, paths, ports, IPs, malformed names, ambiguous/duplicate YAML keys, unknown YAML keys, and a mismatched program name fail closed.
- Hostnames are lowercased, IDNs are converted to ASCII, and a trailing DNS dot is normalized before matching.

Scope files have a 1 MiB limit and are parsed with a safe YAML loader. The effective rules are SHA-256 fingerprinted per run. Candidate names rejected by scope are counted only; their hostnames are not written to SQLite or printed.

## Install and run

Requires Python 3.11 or newer.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .

# Reads scopes/example-corp/scope.yaml and writes data/recon.sqlite3
recon enum --program example-corp
```

Optional arguments:

```text
--scope-file PATH     Use an explicit YAML file (program must still match)
--database PATH       SQLite path (default: RECON_DATABASE_PATH or data/recon.sqlite3)
--sources NAME [...]  Select from crt.sh, certspotter, hackertarget (default: all three)
--timeout SECONDS     Per-request timeout (default: 25)
```

For example, to avoid the free-tier passive-DNS API quota:

```bash
recon enum --program example-corp --sources crt.sh certspotter
```

The CLI prints a flat, deduplicated list of in-scope hostnames and their source provenance. Source errors are shown per provider; a partial run is retained if at least one selected provider returned successfully. If every selected provider fails, the failed run is recorded and the command exits non-zero. Runs include their scope fingerprint and source-level counts. This is snapshot storage only—there is no diffing logic in M1.

## Passive sources

- **crt.sh** — public Certificate Transparency JSON search (`crt.sh`). Historical names and wildcard certificate names can appear; wildcard certificate entries are discarded as non-hostnames.
- **Cert Spotter / SSLMate** — documented public CT issuances API (`api.certspotter.com`). Pagination is followed with a 20-page safety cap. Set `CERTSPOTTER_API_KEY` in the environment if you have an API key; without one, the provider's evaluation limits apply.
- **HackerTarget Host Search** — public passive DNS dataset API (`api.hackertarget.com/hostsearch/`). Free-tier quotas and result caps apply. Set `HACKERTARGET_API_KEY` in the environment if you have a key.

The requests are made to those fixed provider origins only. Redirects are refused, API response bodies are bounded, no data-source URL is user-configurable, and the tool never dereferences candidate names. Provider data is historical/incomplete and is not proof a host currently exists or is in scope; the local scope file remains authoritative.

## SQLite

The default database is `data/recon.sqlite3`, independent of the existing PostgreSQL starter. SQLite stores a `runs` table, a unique `assets` table, and `run_assets` provenance snapshots. The asset's `source` column is a sorted JSON list of source names; each run also records the sources that observed an asset. New asset writes pass a second scope check immediately before the transaction and are protected by a database constraint requiring `in_scope = 1`. The database file is set to owner-only permissions where supported.

Existing rows are historical observations, not proof of current authorization. M2 must load the current scope again and check it immediately before any active probe; no active probing is implemented here.

## Tests

```bash
python -m unittest discover -s tests -v
```
