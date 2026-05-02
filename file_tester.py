"""
file_tester.py — Tests unauthenticated file metadata exposure and direct asset access.

Checks:
  1. GET /files — metadata enumeration (filenames, paths, MIME types)
  2. GET /assets/{id} — direct file download without auth
  3. GET /files/{id} — single-file metadata
"""
from __future__ import annotations

import asyncio
from typing import Optional

from client import DirectusClient
from models import Finding, safe_json, truncate


async def _check_file_listing(client: DirectusClient) -> Optional[Finding]:
    resp, err = await client.get("/files")
    if err or resp is None or resp.status_code != 200:
        return None

    data = safe_json(resp)
    if not data or "errors" in data or "data" not in data:
        return None

    files = data["data"]
    if not isinstance(files, list) or len(files) == 0:
        return None

    return Finding(
        severity="HIGH",
        category="files",
        collection="directus_files",
        detail=(
            f"File metadata is publicly enumerable via /files without authentication "
            f"({len(files)} file(s) returned, including filenames and storage paths)."
        ),
        proof={
            "path":       "/files",
            "status":     resp.status_code,
            "file_count": len(files),
            "sample":     truncate(files[0]),
        },
    )


async def _check_asset_access(
    client: DirectusClient,
    file_id: str,
) -> Optional[Finding]:
    """Probe direct asset download using a known file id."""
    resp, err = await client.get(f"/assets/{file_id}")
    if err or resp is None:
        return None

    # 200 with a Content-Type other than JSON → actual file content served
    if resp.status_code != 200:
        return None

    ct = resp.headers.get("content-type", "")
    if "application/json" in ct.lower():
        # Might be a Directus error JSON
        data = safe_json(resp)
        if data and ("errors" in data or not data.get("data")):
            return None

    return Finding(
        severity="HIGH",
        category="files",
        collection="directus_files",
        detail=(
            f"File assets are directly downloadable without authentication "
            f"(tested /assets/{file_id}, content-type: {ct})."
        ),
        proof={
            "path":         f"/assets/{file_id}",
            "status":       200,
            "content_type": ct,
            "file_id":      file_id,
        },
    )


async def _check_single_file_meta(
    client: DirectusClient,
    file_id: str,
) -> Optional[Finding]:
    resp, err = await client.get(f"/files/{file_id}")
    if err or resp is None or resp.status_code != 200:
        return None

    data = safe_json(resp)
    if not data or "errors" in data or "data" not in data:
        return None

    item = data["data"]
    if not item:
        return None

    return Finding(
        severity="MEDIUM",
        category="files",
        collection="directus_files",
        detail=(
            f"Individual file metadata is accessible without authentication "
            f"(GET /files/{file_id})."
        ),
        proof={
            "path":   f"/files/{file_id}",
            "status": resp.status_code,
            "sample": truncate(item),
        },
    )


# ── Orchestrator ──────────────────────────────────────────────────────────────

async def test_file_access(client: DirectusClient) -> list[Finding]:
    findings: list[Finding] = []

    # Start with the listing — if it fails there's nothing else to probe
    listing_finding = await _check_file_listing(client)
    if listing_finding:
        findings.append(listing_finding)

        # Extract a file id from the listing proof for deeper checks
        sample_raw = listing_finding.proof.get("sample", "")
        file_id: Optional[str] = None
        # Re-fetch listing to get structured first file
        resp, _ = await client.get("/files")
        if resp and resp.status_code == 200:
            data = safe_json(resp)
            if data and isinstance(data.get("data"), list) and data["data"]:
                file_id = data["data"][0].get("id")

        if file_id:
            asset_f, meta_f = await asyncio.gather(
                _check_asset_access(client, str(file_id)),
                _check_single_file_meta(client, str(file_id)),
            )
            if asset_f:
                findings.append(asset_f)
            if meta_f:
                findings.append(meta_f)

    return findings
