"""Sliding-window rate limiting, thread-safe and dependency free."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    """Allow at most ``limit`` events per ``window_seconds`` for a key."""

    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()
        self._last_cleanup = clock()

    def allow(self, key: str, *, limit: int, window_seconds: float) -> bool:
        now = self._clock()
        with self._lock:
            bucket = self._events[key]
            cutoff = now - window_seconds
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            self._maybe_cleanup(now)
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True

    def retry_after(self, key: str, *, window_seconds: float) -> float:
        with self._lock:
            bucket = self._events.get(key)
            if not bucket:
                return 0.0
            return max(0.0, window_seconds - (self._clock() - bucket[0]))

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._events.clear()
            else:
                self._events.pop(key, None)

    def _maybe_cleanup(self, now: float) -> None:
        # Bound memory usage without a background thread.
        if now - self._last_cleanup < 60:
            return
        self._last_cleanup = now
        for key in list(self._events):
            bucket = self._events[key]
            if not bucket or bucket[-1] < now - 300:
                self._events.pop(key, None)

    def active_keys(self) -> int:
        with self._lock:
            return len(self._events)
