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
    data: Any = None,
) -> HttpResult:
    """Perform one request. Network failures and timeouts become an error string.

    There is no automatic retry: the caller (a health check or a user action)
    decides, so a rate limit or a non-idempotent POST is never repeated behind
    the user's back.
    """
    merged = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    merged.update(headers or {})
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            response = client.request(method.upper(), url, headers=merged, json=json, params=params, data=data)
    except (httpx.TimeoutException, httpx.HTTPError) as exc:
        return HttpResult(status_code=0, body=None, error=f"{type(exc).__name__}: {str(exc)[:200]}")
    try:
        body: Any = response.json()
    except ValueError:
        body = response.text[:2000]
    return HttpResult(status_code=response.status_code, body=body)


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
