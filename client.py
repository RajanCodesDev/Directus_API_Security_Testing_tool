"""
client.py — Async HTTP client with retry/backoff, WAF detection, rate-limit tracking.
"""
import asyncio
from typing import Optional

import httpx

# ── WAF fingerprinting ────────────────────────────────────────────────────────

_WAF_HEADER_VENDORS: dict[str, str] = {
    "cf-ray":                  "Cloudflare",
    "x-sucuri-id":             "Sucuri",
    "x-sucuri-cache":          "Sucuri",
    "x-firewall-protection":   "Generic WAF",
    "x-kong-upstream-latency": "Kong Gateway",
    "x-amz-cf-id":             "AWS CloudFront",
    "x-imperva-id":            "Imperva Incapsula",
    "x-iinfo":                 "Imperva Incapsula",
    "x-znl":                   "Znl WAF",
}

# Values we grep inside Server / Via / X-Cache headers
_WAF_SERVER_KEYWORDS: list[tuple[str, str]] = [
    ("cloudflare",  "Cloudflare"),
    ("sucuri",      "Sucuri"),
    ("wordfence",   "Wordfence"),
    ("imunify",     "Imunify360"),
    ("akamai",      "Akamai"),
    ("f5 big-ip",   "F5 BIG-IP"),
    ("barracuda",   "Barracuda"),
    ("fortiweb",    "FortiWeb"),
    ("aws",         "AWS"),
]


class DirectusClient:
    """
    Thin async HTTP wrapper around httpx with:
      - automatic Bearer token injection
      - bounded concurrency via semaphore
      - exponential back-off on 429 / transient errors
      - WAF / rate-limit detection on every response
    """

    def __init__(
        self,
        base_url: str,
        token: Optional[str] = None,
        timeout: int = 15,
        max_retries: int = 3,
        concurrency: int = 5,
        verify_ssl: bool = True,
    ) -> None:
        self.base_url     = base_url.rstrip("/")
        self.token        = token
        self.max_retries  = max_retries
        self._semaphore   = asyncio.Semaphore(concurrency)

        # State written during scan
        self.waf_detected: bool          = False
        self.waf_vendor:   Optional[str] = None
        self.rate_limited: bool          = False

        headers: dict[str, str] = {
            "Content-Type": "application/json",
            "User-Agent":   "DirectusSecurityScanner/2.0",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        self._http = httpx.AsyncClient(
            headers=headers,
            timeout=httpx.Timeout(timeout),
            follow_redirects=True,
            verify=verify_ssl,
        )

    # ── public helpers ────────────────────────────────────────────────────────

    async def get(
        self,
        path: str,
        params: Optional[dict] = None,
    ) -> tuple[Optional[httpx.Response], Optional[str]]:
        return await self._request("GET", path, params=params)

    async def post(
        self,
        path: str,
        body: Optional[dict] = None,
    ) -> tuple[Optional[httpx.Response], Optional[str]]:
        return await self._request("POST", path, json_body=body)

    async def delete(
        self,
        path: str,
    ) -> tuple[Optional[httpx.Response], Optional[str]]:
        return await self._request("DELETE", path)

    async def close(self) -> None:
        await self._http.aclose()

    # ── internal ─────────────────────────────────────────────────────────────

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[dict] = None,
        params: Optional[dict] = None,
    ) -> tuple[Optional[httpx.Response], Optional[str]]:
        url   = f"{self.base_url}/{path.lstrip('/')}"
        delay = 1.0

        async with self._semaphore:
            for attempt in range(self.max_retries + 1):
                try:
                    resp = await self._http.request(
                        method, url, json=json_body, params=params
                    )
                    self._fingerprint(resp)

                    if resp.status_code == 429:
                        self.rate_limited = True
                        retry_after = float(
                            resp.headers.get("retry-after", delay)
                        )
                        if attempt < self.max_retries:
                            await asyncio.sleep(min(retry_after, 30.0))
                            delay *= 2
                            continue

                    return resp, None

                except httpx.TimeoutException:
                    err = "timeout"
                except httpx.NetworkError as exc:
                    err = f"network_error:{exc}"
                except Exception as exc:
                    return None, f"unexpected:{exc}"

                if attempt < self.max_retries:
                    await asyncio.sleep(delay)
                    delay *= 2
                else:
                    return None, err

        return None, "semaphore_timeout"

    def _fingerprint(self, response: httpx.Response) -> None:
        """Detect WAF from response headers (one-shot, stops after first hit)."""
        if self.waf_detected:
            return

        headers = {k.lower(): v for k, v in response.headers.items()}

        # Exact-header match
        for header, vendor in _WAF_HEADER_VENDORS.items():
            if header in headers:
                self._mark_waf(vendor)
                return

        # Value-based match on Server / Via / X-Cache
        for key in ("server", "via", "x-cache"):
            val = headers.get(key, "").lower()
            if not val:
                continue
            for keyword, vendor in _WAF_SERVER_KEYWORDS:
                if keyword in val:
                    self._mark_waf(vendor)
                    return

    def _mark_waf(self, vendor: str) -> None:
        self.waf_detected = True
        self.waf_vendor   = vendor
