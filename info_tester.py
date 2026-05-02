"""
info_tester.py — Server information disclosure checks.
"""
from __future__ import annotations

from typing import Optional

from client import DirectusClient
from models import Finding, safe_json


async def test_server_info(client: DirectusClient) -> list[Finding]:
    findings: list[Finding] = []

    # /server/ping
    ping_resp, _ = await client.get("/server/ping")
    if ping_resp is not None and ping_resp.status_code == 200:
        try:
            if ping_resp.text.strip() == "pong":
                findings.append(Finding(
                    severity="INFO",
                    category="info_disclosure",
                    collection="server",
                    detail="Server ping endpoint (/server/ping) is publicly accessible.",
                    proof={"path": "/server/ping", "status": 200},
                ))
        except Exception:
            pass

    # /server/info — may return Directus version
    info_resp, _ = await client.get("/server/info")
    if info_resp is not None and info_resp.status_code == 200:
        data = safe_json(info_resp)
        if data:
            version: Optional[str] = (
                (data.get("data") or {})
                .get("directus", {})
                .get("version")
            )
            if version:
                findings.append(Finding(
                    severity="INFO",
                    category="info_disclosure",
                    collection="server",
                    detail=f"Directus version disclosed via /server/info: {version}",
                    proof={"path": "/server/info", "version": version},
                ))

    return findings
