"""Thread-safe, size-bounded TTL cache (LRU eviction). Shared by the legacy intel callers and the pivot engine."""
from __future__ import annotations

import threading
import time
from collections import OrderedDict


class TTLCache:
    def __init__(self, max_items: int = 2000, ttl: float = 900.0):
        self.max_items, self.ttl = max_items, ttl
        self._d: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        self.hits = self.misses = 0

    def get(self, key):
        """Return the cached value or None (expired entries are dropped)."""
        with self._lock:
            hit = self._d.get(key)
            if hit and time.time() - hit[0] < hit[2]:
                self._d.move_to_end(key)
                self.hits += 1
                return hit[1]
            if hit:
                del self._d[key]
            self.misses += 1
            return None

    def set(self, key, value, ttl: float | None = None):
        with self._lock:
            self._d[key] = (time.time(), value, ttl if ttl is not None else self.ttl)
            self._d.move_to_end(key)
            while len(self._d) > self.max_items:
                self._d.popitem(last=False)

    def __len__(self):
        return len(self._d)

    def clear(self):
        with self._lock:
            self._d.clear()
