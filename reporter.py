"""
reporter.py — Human-readable terminal output and JSON report serialisation.
"""
from __future__ import annotations

import json
import sys

from models import Finding, ScanResult, SEVERITY_RANK, truncate


# ── ANSI helpers ──────────────────────────────────────────────────────────────

_COLORS: dict[str, str] = {
    "CRITICAL": "\033[91m",   # bright red
    "HIGH":     "\033[93m",   # yellow
    "MEDIUM":   "\033[94m",   # blue
    "LOW":      "\033[96m",   # cyan
    "INFO":     "\033[37m",   # white/grey
}
_BOLD   = "\033[1m"
_DIM    = "\033[2m"
_RESET  = "\033[0m"
_GREEN  = "\033[92m"


def _c(severity: str, text: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"{_COLORS.get(severity, '')}{text}{_RESET}"


def _b(text: str, use_color: bool) -> str:
    return f"{_BOLD}{text}{_RESET}" if use_color else text


# ── Terminal summary ──────────────────────────────────────────────────────────

def print_summary(result: ScanResult, use_color: bool = True) -> None:
    col = use_color

    bar = "═" * 64
    thin = "─" * 64

    print(f"\n{bar}")
    print(f"  {_b('Directus Security Scanner — Findings Report', col)}")
    print(bar)
    print(f"  Target    : {result.target}")
    print(f"  Auth mode : {result.auth_mode.upper()}")
    print(f"  Scanned   : {result.timestamp}")

    if result.waf_detected:
        print(f"  WAF       : {_b('DETECTED', col)} ({result.waf_vendor})")
    if result.rate_limited:
        print(f"  Throttle  : Rate limiting encountered — some checks may be incomplete")

    print(f"{thin}\n")

    findings = result.sorted_findings
    if not findings:
        print(f"  {_c('INFO', '✔  No findings. Instance appears correctly secured.', col)}\n")
    else:
        prev_sev: str | None = None
        for f in findings:
            if f.severity != prev_sev:
                prev_sev = f.severity
                label = _c(f.severity, f"[{f.severity}]", col)
                print(f"{label} {'─' * (60 - len(f.severity) - 2)}")

            print(f"  ▸ {f.detail}")
            print(f"    {_b('Collection', col)} : {f.collection}")
            print(f"    {_b('Evidence  ', col)} : {truncate(f.proof, 180)}")
            print()

    # ── Summary bar ───────────────────────────────────────────────────────────
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    print(thin)
    parts: list[str] = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        n = counts.get(sev, 0)
        if n:
            parts.append(f"{_c(sev, sev, col)}: {n}")
    if parts:
        print("  " + "  ".join(parts))
    else:
        print(f"  {_c('INFO', 'CLEAN', col)}")

    if result.notes:
        print(f"\n  {_b('Notes:', col)}")
        for note in result.notes:
            print(f"    • {note}")

    print(f"{bar}\n")


# ── JSON serialisation ────────────────────────────────────────────────────────

def to_json(result: ScanResult, indent: int = 2) -> str:
    return json.dumps(result.to_dict(), indent=indent, default=str)


def write_json(result: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(to_json(result))
