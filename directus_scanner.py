#!/usr/bin/env python3
"""
directus_scanner.py — Production-grade Directus API Security Scanner

Usage:
  python directus_scanner.py <target_url> [options]

Examples:
  # Anonymous scan (no credentials)
  python directus_scanner.py https://cms.example.com

  # Authenticated scan
  python directus_scanner.py https://cms.example.com --token <bearer_token>

  # Read-only audit (skip write tests)
  python directus_scanner.py https://cms.example.com --no-write

  # Save JSON report
  python directus_scanner.py https://cms.example.com --json --output report.json

  # Increase concurrency for large instances
  python directus_scanner.py https://cms.example.com --concurrency 10

Detection philosophy
  ─────────────────────────────────────────────────────────────────────────────
  Every finding requires PROOF — a valid HTTP status, a parseable JSON body,
  presence of "data", absence of "errors", and a returned item id for writes.
  Partial responses, error bodies, empty arrays, and non-200/201 responses are
  explicitly rejected. Nothing is inferred from keywords or partial strings.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

# Ensure the package directory is on the path regardless of invocation style
sys.path.insert(0, str(Path(__file__).parent))

try:
    import httpx  # noqa: F401 — checked early for a clean error message
except ImportError:
    print(
        "[!] httpx is not installed.\n"
        "    Run: pip install httpx\n"
        "    Or:  pip install -r requirements.txt"
    )
    sys.exit(1)

from client          import DirectusClient
from discovery       import discover_collections
from read_tester     import test_read_all
from write_tester    import test_write_all
from system_tester   import test_system_all
from graphql_tester  import test_graphql_security
from file_tester     import test_file_access
from info_tester     import test_server_info
from models          import ScanResult
from reporter        import print_summary, to_json, write_json


# ── Core scan orchestrator ────────────────────────────────────────────────────

async def run_scan(
    base_url:    str,
    token:       str | None,
    no_write:    bool,
    concurrency: int,
    timeout:     int,
    verbose:     bool,
) -> ScanResult:

    result = ScanResult(
        target    = base_url,
        auth_mode = "authenticated" if token else "anonymous",
        timestamp = datetime.now(timezone.utc).isoformat(),
    )

    client = DirectusClient(
        base_url,
        token       = token,
        concurrency = concurrency,
        timeout     = timeout,
    )

    def log(msg: str) -> None:
        if verbose:
            print(msg, flush=True)

    try:
        print(f"\n[*] Target  : {base_url}", flush=True)
        print(f"[*] Mode    : {result.auth_mode}", flush=True)
        print(f"[*] Started : {result.timestamp}\n", flush=True)

        # ── Phase 1: server info ──────────────────────────────────────────────
        print("[1/6] Server info & version disclosure...", flush=True)
        info_findings = await test_server_info(client)
        result.findings.extend(info_findings)
        log(f"      → {len(info_findings)} finding(s)")

        # ── Phase 2: collection discovery ─────────────────────────────────────
        print("[2/6] Collection discovery via GraphQL introspection...", flush=True)
        readable_cols, writable_cols = await discover_collections(client)

        if not readable_cols and not writable_cols:
            result.notes.append(
                "GraphQL introspection returned no collections — "
                "introspection may be disabled or the instance is unreachable."
            )
            print("      ⚠  No collections discovered via introspection.", flush=True)
        else:
            note = (
                f"Discovered {len(readable_cols)} user-collection query field(s) "
                f"and {len(writable_cols)} mutation field(s) via introspection."
            )
            result.notes.append(note)
            print(f"      Readable : {readable_cols or '—'}", flush=True)
            print(f"      Writable : {writable_cols or '—'}", flush=True)

        # ── Phase 3: read exposure ────────────────────────────────────────────
        print("[3/6] Read exposure (REST /items/...)...", flush=True)
        read_findings = await test_read_all(client, readable_cols)
        result.findings.extend(read_findings)
        exposed = [f.collection for f in read_findings]
        log(f"      Exposed : {exposed or 'none'}")
        print(f"      → {len(read_findings)} exposed collection(s)", flush=True)

        # ── Phase 4: write exposure ───────────────────────────────────────────
        if no_write:
            print("[4/6] Write testing skipped (--no-write)", flush=True)
        else:
            print(
                "[4/6] Write exposure (REST + GraphQL, with cleanup)...",
                flush=True,
            )
            # Use union of readable + writable discovery targets
            write_targets = list(
                dict.fromkeys(writable_cols + readable_cols)  # preserve order, dedupe
            )
            write_findings = await test_write_all(client, write_targets)
            result.findings.extend(write_findings)
            writable = [f.collection for f in write_findings]
            log(f"      Writable: {writable or 'none'}")
            print(f"      → {len(write_findings)} writable collection(s)", flush=True)

        # ── Phase 5: system collections ───────────────────────────────────────
        print("[5/6] System collection protection...", flush=True)
        system_findings = await test_system_all(client)
        result.findings.extend(system_findings)
        log(f"      → {len(system_findings)} system finding(s)")
        print(f"      → {len(system_findings)} system misconfiguration(s)", flush=True)

        # ── Phase 6: GraphQL security + file access ───────────────────────────
        print("[6/6] GraphQL security & file access...", flush=True)
        gql_findings, file_findings = await asyncio.gather(
            test_graphql_security(client),
            test_file_access(client),
        )
        result.findings.extend(gql_findings)
        result.findings.extend(file_findings)
        log(f"      GraphQL: {len(gql_findings)}, Files: {len(file_findings)}")

        # ── Propagate client-observed state ───────────────────────────────────
        result.waf_detected = client.waf_detected
        result.waf_vendor   = client.waf_vendor
        result.rate_limited = client.rate_limited

        if client.waf_detected:
            result.notes.append(
                f"WAF detected ({client.waf_vendor}) — request filtering may have "
                "suppressed some findings (false negatives possible)."
            )
        if client.rate_limited:
            result.notes.append(
                "Rate limiting was encountered during the scan; some checks may "
                "have been throttled or dropped."
            )

    finally:
        await client.close()

    return result


# ── CLI ───────────────────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="directus-scanner",
        description="Production-grade Directus API security scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    p.add_argument(
        "target",
        help="Base URL of the Directus instance (e.g. https://cms.example.com)",
    )
    p.add_argument(
        "--token", "-t",
        default=None,
        help="Bearer token for authenticated scanning",
    )
    p.add_argument(
        "--no-write",
        action="store_true",
        help="Skip write-exposure tests (safe read-only audit)",
    )
    p.add_argument(
        "--json", "-j",
        action="store_true",
        help="Print full JSON report to stdout after the summary",
    )
    p.add_argument(
        "--output", "-o",
        default=None,
        metavar="FILE",
        help="Write JSON report to FILE (e.g. report.json)",
    )
    p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colour in terminal output",
    )
    p.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print per-phase details during the scan",
    )
    p.add_argument(
        "--concurrency", "-c",
        type=int,
        default=5,
        metavar="N",
        help="Max concurrent HTTP requests (default: 5)",
    )
    p.add_argument(
        "--timeout",
        type=int,
        default=15,
        metavar="SECS",
        help="Per-request timeout in seconds (default: 15)",
    )

    return p


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    target = args.target.rstrip("/")
    if not target.startswith(("http://", "https://")):
        parser.error(f"Invalid target URL: '{target}' — must begin with http:// or https://")

    result = asyncio.run(
        run_scan(
            base_url    = target,
            token       = args.token,
            no_write    = args.no_write,
            concurrency = args.concurrency,
            timeout     = args.timeout,
            verbose     = args.verbose,
        )
    )

    # ── Human-readable report ─────────────────────────────────────────────────
    print_summary(result, use_color=not args.no_color)

    # ── JSON to stdout ────────────────────────────────────────────────────────
    if args.json:
        print(to_json(result))

    # ── JSON to file ──────────────────────────────────────────────────────────
    if args.output:
        write_json(result, args.output)
        print(f"[✔] JSON report saved → {args.output}\n")

    # ── Exit code ─────────────────────────────────────────────────────────────
    # 2 = critical findings, 1 = high findings, 0 = clean
    if result.critical:
        sys.exit(2)
    if any(f.severity == "HIGH" for f in result.findings):
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
