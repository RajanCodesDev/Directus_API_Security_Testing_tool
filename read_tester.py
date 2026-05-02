"""
read_tester.py — Tests unauthenticated read exposure on discovered collections.

A collection is marked EXPOSED only when ALL of these hold:
  1. HTTP status == 200
  2. Response body parses as valid JSON
  3. Body has a top-level "data" key
  4. data is a non-empty list  (or a non-null dict for singletons)
  5. No "errors" key is present

Anything else — 401, 403, 404, empty array, null, parse failure — is rejected.
"""
from __future__ import annotations

import asyncio
from typing import Optional

from client import DirectusClient
from models import Finding, safe_json, truncate


# ── Single collection ─────────────────────────────────────────────────────────

async def test_read_collection(
    client: DirectusClient,
    collection: str,
) -> Optional[Finding]:
    """
    Returns a Finding if the collection is genuinely publicly readable, else None.
    Uses ?limit=1 to minimise data transfer on the initial probe.
    On a confirmed hit, re-tests with ?fields=*.* to measure deep-exposure depth.
    """

    # Primary probe
    resp, err = await client.get(
        f"/items/{collection}",
        params={"limit": "1"},
    )

    if err or resp is None:
        return None
    if resp.status_code != 200:
        return None  # 401 / 403 / 404 / 5xx → not exposed

    data = safe_json(resp)
    if data is None:
        return None  # non-JSON body (e.g. HTML error page) → reject

    # Must have no GraphQL/Directus-style error block
    if "errors" in data:
        return None

    # Must have a "data" key
    if "data" not in data:
        return None

    items = data["data"]

    # Reject null and empty list — truly nothing to expose
    if items is None:
        return None
    if isinstance(items, list) and len(items) == 0:
        return None

    # ── Build base proof ──────────────────────────────────────────────────────
    sample = items[0] if isinstance(items, list) else items
    proof: dict = {
        "method":       "GET /items/{collection}?limit=1",
        "status":       resp.status_code,
        "record_count": len(items) if isinstance(items, list) else 1,
        "sample":       truncate(sample),
    }

    # ── Deep-field check (?fields=*.*) ────────────────────────────────────────
    deep_resp, _ = await client.get(
        f"/items/{collection}",
        params={"limit": "1", "fields": "*.*"},
    )
    deep_exposed = False
    if deep_resp is not None and deep_resp.status_code == 200:
        deep_data = safe_json(deep_resp)
        if (
            deep_data
            and "errors" not in deep_data
            and "data" in deep_data
            and deep_data["data"]
        ):
            deep_exposed = True

    proof["deep_relation_exposure"] = deep_exposed

    return Finding(
        severity="HIGH",
        category="read_exposure",
        collection=collection,
        detail=(
            f"Collection '{collection}' is publicly readable without authentication"
            + (" (relational fields also exposed via ?fields=*.*)." if deep_exposed else ".")
        ),
        proof=proof,
    )


# ── All collections ───────────────────────────────────────────────────────────

async def test_read_all(
    client: DirectusClient,
    collections: list[str],
) -> list[Finding]:
    """Concurrently probe all collections; return only confirmed findings."""
    if not collections:
        return []

    tasks = [test_read_collection(client, col) for col in collections]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    return [r for r in results if isinstance(r, Finding)]
