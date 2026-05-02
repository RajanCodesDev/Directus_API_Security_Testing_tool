"""
models.py — Shared data structures and safe utilities.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Optional

import httpx


# ── Finding severity hierarchy ────────────────────────────────────────────────

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass
class Finding:
    severity:   str   # CRITICAL | HIGH | MEDIUM | LOW | INFO
    category:   str   # read_exposure | write_exposure | graphql | files | system | info
    collection: str
    detail:     str
    proof:      dict  # machine-readable evidence — never a raw string

    def to_dict(self) -> dict:
        return {
            "severity":   self.severity,
            "category":   self.category,
            "collection": self.collection,
            "detail":     self.detail,
            "proof":      self.proof,
        }


@dataclass
class ScanResult:
    target:       str
    auth_mode:    str          # anonymous | authenticated
    timestamp:    str
    findings:     list[Finding] = field(default_factory=list)
    notes:        list[str]     = field(default_factory=list)
    waf_detected: bool          = False
    waf_vendor:   Optional[str] = None
    rate_limited: bool          = False

    # ── convenience views ────────────────────────────────────────────────────

    @property
    def read_exposure(self) -> list[Finding]:
        return [f for f in self.findings if f.category == "read_exposure"]

    @property
    def write_exposure(self) -> list[Finding]:
        return [f for f in self.findings if f.category == "write_exposure"]

    @property
    def critical(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == "CRITICAL"]

    @property
    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings, key=lambda f: SEVERITY_RANK.get(f.severity, 99)
        )

    def to_dict(self) -> dict:
        return {
            "target":        self.target,
            "auth_mode":     self.auth_mode,
            "timestamp":     self.timestamp,
            "waf_detected":  self.waf_detected,
            "waf_vendor":    self.waf_vendor,
            "rate_limited":  self.rate_limited,
            "read_exposure": [f.to_dict() for f in self.read_exposure],
            "write_exposure":[f.to_dict() for f in self.write_exposure],
            "critical":      [f.to_dict() for f in self.critical],
            "all_findings":  [f.to_dict() for f in self.sorted_findings],
            "notes":         self.notes,
        }


# ── Utility helpers ───────────────────────────────────────────────────────────

def safe_json(response: Optional[httpx.Response]) -> Optional[dict]:
    """Parse JSON from an httpx response; never raises — returns None on any failure."""
    if response is None:
        return None
    try:
        return response.json()
    except Exception:
        return None


def truncate(value: Any, max_chars: int = 220) -> str:
    """Return a JSON-safe string representation, truncated for evidence fields."""
    try:
        s = json.dumps(value, default=str)
    except Exception:
        s = str(value)
    return s[:max_chars] + (" …" if len(s) > max_chars else "")
