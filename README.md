# Directus Security Scanner

A production-grade CLI tool that audits Directus CMS instances for security
misconfigurations. Every finding is backed by machine-readable proof — no
keyword guessing, no grep, no false positives.

---

## Quick start

```bash
pip install httpx

# Anonymous scan
python directus_scanner.py https://cms.example.com

# Authenticated scan (wider surface — finds auth-gated issues)
python directus_scanner.py https://cms.example.com --token <bearer_token>

# Read-only audit (no write attempts)
python directus_scanner.py https://cms.example.com --no-write

# Save JSON report
python directus_scanner.py https://cms.example.com --json --output report.json

# Verbose with higher concurrency
python directus_scanner.py https://cms.example.com -v --concurrency 10
```

---

## Architecture

```
directus_scanner/
├── directus_scanner.py   CLI entry-point & scan orchestrator
├── client.py             Async HTTP client (retry, backoff, WAF/rate-limit detection)
├── models.py             Finding, ScanResult dataclasses + safe_json / truncate utils
├── discovery.py          Collection discovery via targeted GraphQL introspection
├── read_tester.py        Read-exposure testing (strict multi-condition validation)
├── write_tester.py       Write-exposure testing — REST + GraphQL, with cleanup
├── system_tester.py      System collection protection (users/roles/permissions/files)
├── graphql_tester.py     GraphQL-specific security checks
├── file_tester.py        File metadata & asset-access testing
├── info_tester.py        Server version / info-disclosure checks
├── reporter.py           Terminal summary (ANSI colour) + JSON serialisation
└── requirements.txt
```

---

## Scan phases

| Phase | Module | What it checks |
|-------|--------|----------------|
| 1 | `info_tester` | Version disclosure via `/server/info`, ping endpoint |
| 2 | `discovery` | GraphQL introspection — **queryType.fields** (readable) & **mutationType.fields** (writable) |
| 3 | `read_tester` | `GET /items/{col}?limit=1` + `?fields=*.*` deep probe |
| 4 | `write_tester` | `POST /items/{col}` (REST) + `create_{col}_items` (GraphQL mutation) |
| 5 | `system_tester` | directus_users, directus_roles, directus_permissions, directus_files |
| 6a | `graphql_tester` | Introspection enabled, sensitive types in schema, user data via GQL |
| 6b | `file_tester` | `/files` enumeration, `/assets/{id}` direct download |

---

## Detection logic (no false positives)

### Collection discovery
Uses `__schema.queryType.fields` and `__schema.mutationType.fields` exclusively.
**Not** `__schema.types` — that includes every input type, filter type, and
scalar, leading to hundreds of fake "collections." Derived variants
(`_by_id`, `_aggregated`) are stripped. System collections are separated out
for dedicated testing.

### Read exposure — all conditions must hold
```
HTTP 200
  AND response is valid JSON
  AND "errors" key is absent
  AND "data" key is present
  AND data is a non-empty list  (or non-null dict)
```
Empty arrays, 401/403/404, non-JSON bodies, and `{"data": null}` are all
explicitly rejected.

### Write exposure — all conditions must hold
```
HTTP 200 or 201
  AND response is valid JSON
  AND "errors" key is absent
  AND response.data is a dict
  AND response.data.id is non-null    ← proof of actual persistence
```
Foreign-key validation failures, permission errors, and null-id responses all
produce an `errors` block or a missing `id` — all rejected. Every successfully
created item is immediately deleted (cleanup attempt).

### System collections
Tested against their dedicated REST paths (`/users`, `/roles`, `/permissions`,
`/files`) with the same strict conditions. User creation also validates a real
`id` is returned before marking writable.

### WAF detection
Inspects response headers on every request for fingerprints from Cloudflare,
Sucuri, Imperva, AWS CloudFront, Kong, F5, and others. Findings note that WAF
presence may cause false negatives (blocked probes).

### Rate-limit handling
On HTTP 429, reads `Retry-After` and backs off with exponential delay up to
`max_retries` attempts. Flags `rate_limited: true` in the report.

---

## Output format

### Terminal (human-readable)

```
════════════════════════════════════════════════════════════════
  Directus Security Scanner — Findings Report
════════════════════════════════════════════════════════════════
  Target    : https://cms.example.com
  Auth mode : ANONYMOUS
  Scanned   : 2026-05-02T13:23:54+00:00
────────────────────────────────────────────────────────────────

[CRITICAL] ──────────────────────────────────────────────────
  ▸ SYSTEM collection 'directus_users' is readable without
    authentication — this is a critical misconfiguration.
    Collection : directus_users
    Evidence   : {"path": "/users", "status": 200, "count": 3,
                  "sample": "{\"email\":\"admin@example.com\"}"}

  ▸ Collection 'posts' allows unauthenticated write via REST POST
    (item id=42 was created and cleanup attempted).
    Collection : posts
    Evidence   : {"method": "REST POST", "status": 201, "created_id": 42}

[HIGH] ──────────────────────────────────────────────────────
  ▸ Collection 'blog' is publicly readable (150 records, deep
    relational fields also exposed via ?fields=*.*)
    ...

────────────────────────────────────────────────────────────────
  CRITICAL: 2  HIGH: 2  LOW: 1  INFO: 1
════════════════════════════════════════════════════════════════
```

### JSON (--json / --output)

```json
{
  "target": "https://cms.example.com",
  "auth_mode": "anonymous",
  "timestamp": "2026-05-02T13:23:54+00:00",
  "waf_detected": false,
  "waf_vendor": null,
  "rate_limited": false,
  "read_exposure": [ ... ],
  "write_exposure": [ ... ],
  "critical": [ ... ],
  "all_findings": [ ... ],
  "notes": [ ... ]
}
```

Each finding:
```json
{
  "severity": "CRITICAL",
  "category": "write_exposure",
  "collection": "posts",
  "detail": "Collection 'posts' allows unauthenticated write via REST POST (item id=42).",
  "proof": {
    "method": "REST POST /items/posts",
    "status": 201,
    "created_id": 42
  }
}
```

---

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Clean — no medium/high/critical findings |
| 1 | HIGH severity findings present |
| 2 | CRITICAL severity findings present |

Suitable for use in CI/CD pipelines.

---

## Options

```
positional arguments:
  target            Base URL (e.g. https://cms.example.com)

options:
  --token, -t       Bearer token for authenticated scanning
  --no-write        Skip write-exposure tests (read-only audit)
  --json, -j        Print JSON report to stdout
  --output, -o FILE Write JSON report to file
  --no-color        Disable ANSI colour
  --verbose, -v     Print per-phase progress details
  --concurrency, -c Max concurrent requests (default: 5)
  --timeout SECS    Per-request timeout (default: 15)
```
