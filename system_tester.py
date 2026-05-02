"""
system_tester.py — Tests protection of Directus system collections.

These endpoints should NEVER be accessible without authentication:
  /users            (directus_users)
  /roles            (directus_roles)
  /permissions      (directus_permissions)
  /files            (directus_files)

Any unauthenticated read of non-empty data or successful write is CRITICAL.
"""
from __future__ import annotations

import asyncio
import uuid
from typing import Optional

from client import DirectusClient
from models import Finding, safe_json, truncate


# ── Per-collection spec ───────────────────────────────────────────────────────

_SYSTEM_SPEC: list[dict] = [
    {
        "collection": "directus_users",
        "read_path":  "/users",
        "write_path": "/users",
        "write_body": lambda: {
            "email":    f"scan_{uuid.uuid4().hex[:8]}@scanner.invalid",
            "password": f"Sc@n_{uuid.uuid4().hex[:8]}!",
        },
        "id_field": "id",
    },
    {
        "collection": "directus_roles",
        "read_path":  "/roles",
        "write_path": "/roles",
        "write_body": lambda: {"name": f"__scan_{uuid.uuid4().hex[:8]}__"},
        "id_field": "id",
    },
    {
        "collection": "directus_permissions",
        "read_path":  "/permissions",
        "write_path": "/permissions",
        "write_body": lambda: {
            "collection": "__scan__",
            "action":     "read",
        },
        "id_field": "id",
    },
    {
        "collection": "directus_files",
        "read_path":  "/files",
        "write_path": None,   # multipart upload — skip write test
        "write_body": None,
        "id_field": "id",
    },
]


# ── Single system collection ──────────────────────────────────────────────────

async def _test_system_read(
    client: DirectusClient,
    spec:   dict,
) -> Optional[Finding]:
    collection = spec["collection"]
    path       = spec["read_path"]

    resp, err = await client.get(path)
    if err or resp is None or resp.status_code != 200:
        return None

    data = safe_json(resp)
    if not data or "errors" in data or "data" not in data:
        return None

    items = data["data"]
    if items is None:
        return None
    if isinstance(items, list) and len(items) == 0:
        return None

    sample = items[0] if isinstance(items, list) else items

    return Finding(
        severity="CRITICAL",
        category="system_exposure",
        collection=collection,
        detail=(
            f"SYSTEM collection '{collection}' is readable without "
            f"authentication — this is a critical misconfiguration."
        ),
        proof={
            "path":   path,
            "status": resp.status_code,
            "count":  len(items) if isinstance(items, list) else 1,
            "sample": truncate(sample),
        },
    )


async def _test_system_write(
    client: DirectusClient,
    spec:   dict,
) -> Optional[Finding]:
    collection = spec["collection"]
    path       = spec.get("write_path")
    body_fn    = spec.get("write_body")

    if not path or not body_fn:
        return None

    body = body_fn()
    resp, err = await client.post(path, body=body)

    if err or resp is None or resp.status_code not in (200, 201):
        return None

    data = safe_json(resp)
    if not data or "errors" in data or "data" not in data:
        return None

    item = data["data"]
    if not item or not isinstance(item, dict):
        return None

    item_id = item.get(spec.get("id_field", "id"))
    if item_id is None:
        return None

    # Cleanup
    await client.delete(f"{path}/{item_id}")

    return Finding(
        severity="CRITICAL",
        category="write_exposure",
        collection=collection,
        detail=(
            f"SYSTEM collection '{collection}' allows unauthenticated write "
            f"(item id={item_id} created at {path})."
        ),
        proof={
            "path":       path,
            "status":     resp.status_code,
            "created_id": item_id,
            "payload":    truncate(body),
        },
    )


async def _test_one_system(
    client: DirectusClient,
    spec:   dict,
) -> list[Finding]:
    read_f, write_f = await asyncio.gather(
        _test_system_read(client, spec),
        _test_system_write(client, spec),
    )
    return [f for f in (read_f, write_f) if f is not None]


# ── All system collections ────────────────────────────────────────────────────

async def test_system_all(client: DirectusClient) -> list[Finding]:
    tasks   = [_test_one_system(client, spec) for spec in _SYSTEM_SPEC]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    findings: list[Finding] = []
    for r in results:
        if isinstance(r, list):
            findings.extend(r)
    return findings
