"""
graphql_tester.py — GraphQL-specific security checks.

Tests:
  1. Introspection enabled (schema discovery possible without auth)
  2. Sensitive system types visible in full introspection dump
  3. User/email data accessible via direct GraphQL query
  4. File metadata via GraphQL
"""
from __future__ import annotations

import asyncio
from typing import Optional

from client import DirectusClient
from models import Finding, safe_json, truncate


_SENSITIVE_TYPES: frozenset[str] = frozenset({
    "directus_users",
    "directus_roles",
    "directus_permissions",
    "directus_activity",
    "directus_revisions",
})

_FULL_SCHEMA_QUERY = """
{
  __schema {
    types {
      name
      fields {
        name
      }
    }
  }
}
"""

_USER_DATA_QUERY = '{ users { id email role { name } } }'
_FILE_DATA_QUERY = '{ directus_files { id filename_download } }'


# ── Introspection check ───────────────────────────────────────────────────────

async def _check_introspection(client: DirectusClient) -> Optional[Finding]:
    resp, err = await client.post(
        "/graphql",
        body={"query": "{ __schema { queryType { name } } }"},
    )
    if err or resp is None or resp.status_code != 200:
        return None

    data = safe_json(resp)
    if not data or "errors" in data:
        return None
    if not (data.get("data") or {}).get("__schema"):
        return None

    return Finding(
        severity="LOW",
        category="graphql",
        collection="graphql",
        detail=(
            "GraphQL introspection is enabled — the full schema is discoverable "
            "without authentication, aiding targeted attacks."
        ),
        proof={"endpoint": "/graphql", "introspection": "enabled"},
    )


# ── Sensitive type exposure ───────────────────────────────────────────────────

async def _check_schema_leaks(client: DirectusClient) -> Optional[Finding]:
    resp, err = await client.post("/graphql", body={"query": _FULL_SCHEMA_QUERY})
    if err or resp is None or resp.status_code != 200:
        return None

    data = safe_json(resp)
    if not data or "errors" in data:
        return None

    types: list[dict] = (
        (data.get("data") or {})
        .get("__schema", {})
        .get("types", [])
    )

    exposed: list[str] = []
    for t in types:
        if not isinstance(t, dict):
            continue
        name = (t.get("name") or "").lower()
        if name in _SENSITIVE_TYPES and t.get("fields"):
            exposed.append(t["name"])

    if not exposed:
        return None

    return Finding(
        severity="HIGH",
        category="graphql",
        collection="graphql",
        detail=(
            f"Sensitive Directus system types are visible in the GraphQL schema "
            f"without authentication: {exposed}."
        ),
        proof={"exposed_types": exposed},
    )


# ── Direct user data query ────────────────────────────────────────────────────

async def _check_user_data(client: DirectusClient) -> Optional[Finding]:
    resp, err = await client.post("/graphql", body={"query": _USER_DATA_QUERY})
    if err or resp is None or resp.status_code != 200:
        return None

    data = safe_json(resp)
    if not data or "errors" in data:
        return None

    users = (data.get("data") or {}).get("users")
    if not isinstance(users, list) or len(users) == 0:
        return None

    return Finding(
        severity="CRITICAL",
        category="graphql",
        collection="directus_users",
        detail=(
            f"User records (including emails) are accessible via GraphQL "
            f"without authentication ({len(users)} user(s) returned)."
        ),
        proof={
            "query":      _USER_DATA_QUERY,
            "user_count": len(users),
            "sample":     truncate(users[0]),
        },
    )


# ── File metadata via GraphQL ─────────────────────────────────────────────────

async def _check_files_gql(client: DirectusClient) -> Optional[Finding]:
    resp, err = await client.post("/graphql", body={"query": _FILE_DATA_QUERY})
    if err or resp is None or resp.status_code != 200:
        return None

    data = safe_json(resp)
    if not data or "errors" in data:
        return None

    files = (data.get("data") or {}).get("directus_files")
    if not isinstance(files, list) or len(files) == 0:
        return None

    return Finding(
        severity="HIGH",
        category="graphql",
        collection="directus_files",
        detail=(
            f"File metadata is accessible via GraphQL without authentication "
            f"({len(files)} file(s) enumerated)."
        ),
        proof={
            "query":      _FILE_DATA_QUERY,
            "file_count": len(files),
            "sample":     truncate(files[0]),
        },
    )


# ── Orchestrator ──────────────────────────────────────────────────────────────

async def test_graphql_security(client: DirectusClient) -> list[Finding]:
    checks = await asyncio.gather(
        _check_introspection(client),
        _check_schema_leaks(client),
        _check_user_data(client),
        _check_files_gql(client),
        return_exceptions=True,
    )
    return [c for c in checks if isinstance(c, Finding)]
