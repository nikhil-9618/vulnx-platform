"""Distributed rate limiting with an in-process fallback.

Production uses Redis (shared across replicas); development and tests use a
thread-safe in-memory sliding window so the app has no hard dependency on Redis.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Callable

from app.core.config import settings
from app.core.errors import ApiError

try:  # pragma: no cover - exercised only when Redis is reachable
    import redis.asyncio as redis_async
except Exception:  # pragma: no cover
    redis_async = None


class InMemoryRateLimiter:
    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                retry_after = max(1, int(window_seconds - (now - bucket[0])))
                return False, retry_after
            bucket.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class RedisRateLimiter:
    """Fixed-window counter; adequate for abuse protection and cheap to operate."""

    def __init__(self, client) -> None:  # noqa: ANN001
        self._client = client

    async def allow(self, key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
        window = int(time.time() // window_seconds)
        redis_key = f"vulnx:rl:{key}:{window}"
        count = await self._client.incr(redis_key)
        if count == 1:
            await self._client.expire(redis_key, window_seconds)
        if count > limit:
            ttl = await self._client.ttl(redis_key)
            return False, max(1, int(ttl))
        return True, 0


memory_limiter = InMemoryRateLimiter()
_redis_limiter: RedisRateLimiter | None = None


def get_limiter():  # noqa: ANN201
    global _redis_limiter
    if redis_async is not None and settings.redis_url and settings.environment == "production":
        if _redis_limiter is None:
            _redis_limiter = RedisRateLimiter(redis_async.from_url(settings.redis_url, decode_responses=True))
        return _redis_limiter
    return memory_limiter


async def check_rate_limit(scope: str, identity: str, limit: int, window_seconds: int) -> None:
    limiter = get_limiter()
    result = limiter.allow(f"{scope}:{identity}", limit, window_seconds)
    if hasattr(result, "__await__"):
        allowed, retry_after = await result  # type: ignore[misc]
    else:
        allowed, retry_after = result  # type: ignore[misc]
    if not allowed:
        raise ApiError(
            429,
            "rate_limited",
            "Too many requests. Please wait and try again.",
            headers={"Retry-After": str(retry_after)},
        )
