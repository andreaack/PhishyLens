"""Shared safety primitives: bounded TTL cache, per-provider token bucket, request budget, config loader."""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field

from utils.ttl_cache import TTLCache  # noqa: F401  (re-exported for intel callers)


class RateLimiter:
    """Token bucket per key. try_acquire() never blocks: pivots skip instead of stalling a request."""

    def __init__(self):
        self._b: dict = {}
        self._lock = threading.Lock()

    def try_acquire(self, key: str, per_minute: int) -> bool:
        if per_minute <= 0:
            return False
        now = time.time()
        with self._lock:
            tokens, last = self._b.get(key, (float(per_minute), now))
            tokens = min(float(per_minute), tokens + (now - last) * per_minute / 60.0)
            if tokens < 1.0:
                self._b[key] = (tokens, now)
                return False
            self._b[key] = (tokens - 1.0, now)
            return True

    def reset(self):
        with self._lock:
            self._b.clear()


@dataclass
class PivotLimits:
    """Conservative defaults. Override via config/intel.yaml or request body (clamped to HARD_MAX)."""
    max_depth: int = 1
    max_nodes: int = 25
    max_requests: int = 20
    max_seconds: float = 20.0
    per_call_timeout: float = 6.0
    workers: int = 4

    HARD_MAX = {"max_depth": 3, "max_nodes": 100, "max_requests": 80, "max_seconds": 60.0,
                "per_call_timeout": 10.0, "workers": 6}

    def clamp(self) -> "PivotLimits":
        for k, hi in self.HARD_MAX.items():
            v = getattr(self, k)
            setattr(self, k, max(type(hi)(1) if k != "max_depth" else 0, min(type(hi)(v), hi)))
        return self


@dataclass
class RequestBudget:
    max_requests: int
    deadline: float
    used: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def take(self) -> bool:
        with self._lock:
            if self.used >= self.max_requests or time.time() >= self.deadline:
                return False
            self.used += 1
            return True

    def expired(self) -> bool:
        return time.time() >= self.deadline or self.used >= self.max_requests


# one process-wide cache + limiter (per-instance on serverless; documented)
CACHE = TTLCache(ttl=float(os.getenv("INTEL_CACHE_TTL", "900")))
LIMITER = RateLimiter()


def load_limits(path: str | None = None, overrides: dict | None = None) -> PivotLimits:
    """Defaults < config/intel.yaml < request overrides; always clamped. A bad file falls back to defaults."""
    lim = PivotLimits()
    try:
        import yaml
        p = path or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "intel.yaml")
        if os.path.exists(p) and os.path.getsize(p) < 16384:
            with open(p, encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
            for k, v in (data.get("pivot") or {}).items():
                if k in PivotLimits.HARD_MAX and isinstance(v, (int, float)) and not isinstance(v, bool):
                    setattr(lim, k, v)
    except Exception:
        pass
    for k, v in (overrides or {}).items():
        if k in PivotLimits.HARD_MAX and isinstance(v, (int, float)) and not isinstance(v, bool):
            setattr(lim, k, v)
    return lim.clamp()
