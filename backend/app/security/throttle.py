"""In-process sliding-window limiter for login attempts per client IP.

MVP limitation: state is per backend process. A multi-instance deployment must move this to a shared
store (e.g. Redis). Per-account lockout is persisted in the database and is therefore global.
"""

import threading
import time
from collections import defaultdict, deque


class SlidingWindowLimiter:
    def __init__(self, max_events: int, window_seconds: float = 60.0) -> None:
        self.max_events = max_events
        self.window = window_seconds
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str) -> bool:
        """Record an event; return False if the key is over the limit."""
        now = time.monotonic()
        with self._lock:
            q = self._events[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.max_events:
                return False
            q.append(now)
            if len(self._events) > 10_000:  # bound memory
                for k in [k for k, v in self._events.items() if not v][:5_000]:
                    del self._events[k]
            return True

    def blocked(self, key: str) -> bool:
        """True if the key is at the limit, WITHOUT recording an event."""
        now = time.monotonic()
        with self._lock:
            q = self._events.get(key)
            if not q:
                return False
            while q and now - q[0] > self.window:
                q.popleft()
            return len(q) >= self.max_events

    def reset(self) -> None:
        with self._lock:
            self._events.clear()
