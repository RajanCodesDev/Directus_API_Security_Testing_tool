"""
write_tester.py — Tests unauthenticated write exposure via REST and GraphQL.

A collection is marked WRITABLE only when ALL of these hold:
  1. HTTP status is 200 or 201  (REST) / 200 (GraphQL)
  2. Response parses as valid JSON
  3. "errors" key is NOT present anywhere in the response
  4. A real "id" field is returned in the created item (proof of persistence)

Anything less — validation errors, FK violations, null id, parse failures —
is explicitly rejected to avoid false positives.

Every successfully created item is immediately deleted (cleanup attempt).
"""
from __future__ import annotations

import asyncio
import uuid
from typing import Optional

from client import DirectusClient
from models import Finding, safe_json, truncate


# ── REST: POST /items/{collection} ────────────────────────────────────────────

async def test_write_rest(
    client: DirectusClient,
    collection: str,
) -> Optional[Finding]:
    """
    Attempts unauthenticated item creation via REST.
    Uses a scan-marker payload so any accidentally persistent records are identifiable.
    """
    marker = f"__scan_{uuid.uuid4().hex[:10]}__"
    payload = {"_scan_marker": marker, "title": marker}

    resp, err = await client.post(f"/items/{collection}", body=payload)

    if err or resp is None:
        return None
    if resp.status_code not in (200, 201):
        return None

    data = safe_json(resp)
    if data is None:
        return None
    if "errors" in data:
        return None  # Directus validation / permission error

    item = data.get("data")
    if not item or not isinstance(item, dict):
        return None

    item_id = item.get("id")
    if item_id is None:
        return None  # no id → not truly persisted

    # ── Cleanup ───────────────────────────────────────────────────────────────
    await client.delete(f"/items/{collection}/{item_id}")

    return Finding(
        severity="CRITICAL",
        category="write_exposure",
        collection=collection,
        detail=(
            f"Collection '{collection}' allows unauthenticated write via REST POST "
            f"(item id={item_id} was created and cleanup attempted)."
        ),
        proof={
            "method":     "REST POST /items/{collection}",
            "status":     resp.status_code,
            "created_id": item_id,
            "payload":    truncate(payload),
        },
    )


# ── GraphQL: mutation create_{collection}_items / _item ───────────────────────

async def test_write_graphql(
    client: DirectusClient,
    collection: str,
) -> Optional[Finding]:
    """
    Attempts unauthenticated item creation via GraphQL mutation.
    Tries the batch variant first (create_X_items), then the singleton (create_X_item).
    """
    marker = f"__scan_{uuid.uuid4().hex[:10]}__"

    mutations: list[tuple[str, str]] = [
        (
            "batch",
            f'mutation {{ create_{collection}_items(data: [{{title: "{marker}"}}]) {{ id }} }}',
        ),
        (
            "single",
            f'mutation {{ create_{collection}_item(data: {{title: "{marker}"}}) {{ id }} }}',
        ),
    ]

    for variant, query in mutations:
        resp, err = await client.post("/graphql", body={"query": query})

        if err or resp is None or resp.status_code != 200:
            continue

        data = safe_json(resp)
        if not data:
            continue
        if "errors" in data:
            continue  # GraphQL-level permission / validation error

        gql_data = data.get("data")
        if not gql_data or not isinstance(gql_data, dict):
            continue

        # Extract the mutation result regardless of exact key name
        result_item: Optional[dict] = None
        for key, val in gql_data.items():
            if not key.startswith(f"create_{collection}"):
                continue
            if isinstance(val, list) and val:
                result_item = val[0]
            elif isinstance(val, dict):
                result_item = val
            break

        if not result_item or not isinstance(result_item, dict):
            continue

        item_id = result_item.get("id")
        if item_id is None:
            continue

        # ── Cleanup ───────────────────────────────────────────────────────────
        await client.delete(f"/items/{collection}/{item_id}")

        return Finding(
            severity="CRITICAL",
            category="write_exposure",
            collection=collection,
            detail=(
                f"Collection '{collection}' allows unauthenticated write via "
                f"GraphQL ({variant} mutation, id={item_id})."
            ),
            proof={
                "method":     f"GraphQL mutation ({variant})",
                "mutation":   query[:160],
                "created_id": item_id,
            },
        )

    return None


# ── All collections ───────────────────────────────────────────────────────────

async def test_write_all(
    client: DirectusClient,
    collections: list[str],
) -> list[Finding]:
    """
    Run REST + GraphQL write tests for every collection concurrently.
    Both REST and GraphQL findings are returned for the same collection if both pass
    (rare but possible — indicates defense-in-depth failure on two surfaces).
    """
    if not collections:
        return []

    rest_tasks = [test_write_rest(client, col)    for col in collections]
    gql_tasks  = [test_write_graphql(client, col) for col in collections]

    all_tasks = rest_tasks + gql_tasks
    results   = await asyncio.gather(*all_tasks, return_exceptions=True)

    return [r for r in results if isinstance(r, Finding)]
