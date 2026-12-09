"""Small HTTP helper for outbound integration calls.

Every outbound call goes through this module so timeouts, headers and error
handling are identical everywhere, and so tests can replace one function instead
of patching httpx in several places. Responses are treated as untrusted data.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

import httpx

logger = logging.getLogger("vulnx.integrations.http")

USER_AGENT = "VulnX-Integrations/1.0"


@dataclass
class HttpResult:
    status_code: int
    body: Any
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status_code < 300


def request(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json: Any = None,
    params: dict[str, Any] | None = None,
    timeout: float = 8.0,
    retries: int = 1,
    data: Any = None,
) -> HttpResult:
    """Perform one request. Network failures and timeouts become an error string.

    A single retry is attempted for timeouts and 5xx responses with a short
    backoff. Rate limits (429) are never retried in a loop: the caller decides,
    so a free-tier quota is not burned by silent retries.
    """
    merged = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    merged.update(headers or {})
    attempts = max(1, retries + 1)
    last: HttpResult | None = None
    for attempt in range(attempts):
        try:
            with httpx.Client(timeout=timeout, follow_redirects=False) as client:
                response = client.request(method.upper(), url, headers=merged, json=json, params=params, data=data)
            body: Any
            try:
                body = response.json()
            except ValueError:
                body = response.text[:2000]
            last = HttpResult(status_code=response.status_code, body=body)
            if response.status_code == 429:
                return last
            if response.status_code < 500:
                return last
        except (httpx.TimeoutException, httpx.HTTPError) as exc:
            last = HttpResult(status_code=0, body=None, error=f"{type(exc).__name__}: {str(exc)[:200]}")
        if attempt + 1 < attempts:
            import time

            time.sleep(0.25 * (attempt + 1))
    return last or HttpResult(status_code=0, body=None, error="request_failed")


def host_of(url: str) -> str:
    try:
        return httpx.URL(url).host
    except Exception:  # noqa: BLE001
        return ""


def download(url: str, *, headers: dict[str, str] | None = None, timeout: float = 60.0, max_bytes: int = 100 * 1024 * 1024) -> tuple[bytes | None, str | None]:
    """Fetch a binary body (repository archives). Returns (content, error)."""
    merged = {"User-Agent": USER_AGENT}
    merged.update(headers or {})
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            with client.stream("GET", url, headers=merged) as response:
                if response.status_code >= 400:
                    return None, f"HTTP {response.status_code}"
                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        return None, "artifact_too_large"
                    chunks.append(chunk)
                return b"".join(chunks), None
    except (httpx.TimeoutException, httpx.HTTPError) as exc:
        return None, f"{type(exc).__name__}: {str(exc)[:160]}"
