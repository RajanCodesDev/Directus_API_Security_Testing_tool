"""
discovery.py — Collection discovery via GraphQL introspection.

Uses __schema.queryType.fields and __schema.mutationType.fields —
NOT all schema types — to avoid treating internal types as collections.
"""
from __future__ import annotations

import re
from typing import Optional

from client import DirectusClient
from models import safe_json


# ── Known Directus system collection names ────────────────────────────────────
# These are tested separately by system.py; excluded from the user-collection lists.

SYSTEM_COLLECTIONS: frozenset[str] = frozenset({
    "directus_users",
    "directus_roles",
    "directus_permissions",
    "directus_files",
    "directus_folders",
    "directus_activity",
    "directus_revisions",
    "directus_settings",
    "directus_webhooks",
    "directus_flows",
    "directus_operations",
    "directus_panels",
    "directus_dashboards",
    "directus_translations",
    "directus_presets",
    "directus_shares",
    "directus_versions",
})

# GraphQL meta / Directus server-info query fields to skip
_SKIP_QUERY_FIELDS: frozenset[str] = frozenset({
    "extensions",
    "server_info",
    "users_me",
})

# Suffixes that indicate a derived query field rather than a base collection
_DERIVED_SUFFIXES = ("_by_id", "_aggregated", "_by_version")

# ── Targeted introspection query ──────────────────────────────────────────────

_INTROSPECTION_QUERY = """
{
  __schema {
    queryType {
      fields {
        name
      }
    }
    mutationType {
      fields {
        name
      }
    }
  }
}
"""


async def discover_collections(
    client: DirectusClient,
) -> tuple[list[str], list[str]]:
    """
    Returns (readable_user_collections, writable_user_collections).

    readable  — inferred from queryType fields (after filtering noise)
    writable  — inferred from mutationType fields matching create_*_items
    """
    resp, err = await client.post("/graphql", body={"query": _INTROSPECTION_QUERY})

    if err or resp is None or resp.status_code != 200:
        return [], []

    data = safe_json(resp)
    if not data:
        return [], []

    schema = (data.get("data") or {}).get("__schema") or {}

    # ── Readable collections from queryType ──────────────────────────────────
    raw_query_fields: list[dict] = (
        (schema.get("queryType") or {}).get("fields") or []
    )
    query_names: set[str] = {
        f["name"]
        for f in raw_query_fields
        if isinstance(f, dict) and "name" in f
    }

    readable: list[str] = []
    for name in sorted(query_names):
        if name.startswith("__"):
            continue
        if name in _SKIP_QUERY_FIELDS:
            continue
        if any(name.endswith(sfx) for sfx in _DERIVED_SUFFIXES):
            continue
        if name in SYSTEM_COLLECTIONS:
            continue
        readable.append(name)

    # ── Writable collections from mutationType ────────────────────────────────
    raw_mutation_fields: list[dict] = (
        (schema.get("mutationType") or {}).get("fields") or []
    )
    mutation_names: set[str] = {
        f["name"]
        for f in raw_mutation_fields
        if isinstance(f, dict) and "name" in f
    }

    seen_writable: set[str] = set()
    writable: list[str] = []

    for name in sorted(mutation_names):
        # Prefer create_*_items (batch); also accept create_*_item (single)
        m = re.match(r"^create_(.+)_items?$", name)
        if not m:
            continue
        col = m.group(1)
        if col in seen_writable:
            continue
        if col in SYSTEM_COLLECTIONS:
            continue
        seen_writable.add(col)
        writable.append(col)

    return readable, writable


async def introspection_enabled(client: DirectusClient) -> Optional[dict]:
    """
    Returns the raw introspection response dict if introspection is on, else None.
    Used by graphql.py for schema-leak analysis.
    """
    resp, err = await client.post(
        "/graphql",
        body={"query": "{ __schema { queryType { name } } }"},
    )
    if err or resp is None or resp.status_code != 200:
        return None
    data = safe_json(resp)
    if not data:
        return None
    if (data.get("data") or {}).get("__schema"):
        return data
    return None
