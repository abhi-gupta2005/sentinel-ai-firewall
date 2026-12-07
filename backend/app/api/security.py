"""API-key authentication, admin authorization and per-client rate limiting.

* Client keys (``SENTINEL_API_KEYS``): sent as ``X-API-Key`` or
  ``Authorization: Bearer``. With no keys configured, the API is open,
  which is allowed only outside production.
* Admin key (``SENTINEL_ADMIN_API_KEY``): sent as ``X-Admin-Key``, needed
  for policy changes and approval decisions. With no admin key, admin
  actions work only in development.
* Keys are compared in constant time and never logged; clients are
  identified by a short hash of their key (or of their IP when keys are off).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import threading
import time
from dataclasses import dataclass

from fastapi import Request

from app.api.errors import APIError
from app.config import Settings

MAX_BUCKETS = 10_000


def _short_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _supplied_key(request: Request) -> str | None:
    key = request.headers.get("x-api-key")
    if key:
        return key.strip()
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip() or None
    return None


def client_ip(request: Request, settings: Settings) -> str:
    if settings.trust_proxy_headers:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _matches_any(supplied: str, keys: list[str]) -> bool:
    # Compare against every key so timing does not reveal which one matched.
    matched = False
    for key in keys:
        matched |= hmac.compare_digest(supplied.encode(), key.encode())
    return matched


def authenticate_client(request: Request, settings: Settings) -> str:
    """Return an anonymised client id, or raise 401."""
    keys = settings.client_api_keys()
    if not keys:
        return f"ip:{_short_hash(client_ip(request, settings))}"
    supplied = _supplied_key(request)
    if not supplied or not _matches_any(supplied, keys):
        raise APIError(401, "unauthorized", "missing or invalid API key", headers={"WWW-Authenticate": "Bearer"})
    return f"key:{_short_hash(supplied)}"


def authorize_admin(request: Request, settings: Settings) -> str:
    """Return the admin actor id, or raise 403."""
    admin = settings.admin_api_key
    if admin is None:
        if settings.is_production:
            raise APIError(403, "forbidden", "admin API is disabled: set SENTINEL_ADMIN_API_KEY")
        return "dev-admin"
    supplied = request.headers.get("x-admin-key", "").strip()
    if not supplied or not hmac.compare_digest(supplied.encode(), admin.get_secret_value().encode()):
        raise APIError(403, "forbidden", "admin key required for this action")
    return f"admin:{_short_hash(supplied)}"


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    """Token bucket per client: ``burst`` requests at once, refilled at ``per_minute``."""

    def __init__(self, per_minute: int, burst: int):
        self.rate = per_minute / 60.0
        self.capacity = float(burst)
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, cost: float = 1.0) -> tuple[bool, float, int]:
        """(allowed, retry_after_seconds, remaining)."""
        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= MAX_BUCKETS:
                    oldest = min(self._buckets, key=lambda k: self._buckets[k].updated)
                    del self._buckets[oldest]
                bucket = self._buckets[key] = _Bucket(self.capacity, now)
            bucket.tokens = min(self.capacity, bucket.tokens + (now - bucket.updated) * self.rate)
            bucket.updated = now
            if bucket.tokens >= cost:
                bucket.tokens -= cost
                return True, 0.0, int(bucket.tokens)
            return False, (cost - bucket.tokens) / self.rate, 0

    def check(self, key: str, cost: float = 1.0) -> None:
        allowed, retry_after, _ = self.hit(key, cost)
        if not allowed:
            raise APIError(
                429,
                "rate_limited",
                "rate limit exceeded",
                headers={"Retry-After": str(max(1, math.ceil(retry_after)))},
            )
