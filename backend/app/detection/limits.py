"""Cooperative processing deadline for ingestion (no I/O; safe to use from the pure detection engine).

Python threads cannot be killed, so long-running work checks `check_deadline()` at safe points instead.
The deadline is a ContextVar: each worker thread sets its own and other threads are unaffected.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

_deadline: ContextVar[float | None] = ContextVar("identityops_deadline", default=None)


class DeadlineExceeded(Exception):
    """Processing exceeded its time budget."""


@contextmanager
def deadline(seconds: float | None) -> Iterator[None]:
    token = _deadline.set(time.monotonic() + seconds if seconds else None)
    try:
        yield
    finally:
        _deadline.reset(token)


def check_deadline() -> None:
    limit = _deadline.get()
    if limit is not None and time.monotonic() > limit:
        raise DeadlineExceeded("Processing time limit exceeded")
