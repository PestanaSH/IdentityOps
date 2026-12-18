"""Periodic maintenance: fail stale `processing` assessments and reopen expired risk acceptances.

Runs in a daemon thread started by the app lifespan (every MAINTENANCE_INTERVAL_SECONDS; 0 disables it)
and on demand via `python -m app.cli maintenance` (e.g. from cron when the thread is disabled).
Every step is idempotent and safe to run concurrently on several replicas.
"""

from __future__ import annotations

import logging
import threading

from app.config import get_settings
from app.db import get_sessionmaker
from app.services.findings import expire_acceptances
from app.services.jobs import expire_stale

log = logging.getLogger("identityops.maintenance")


def run_once() -> dict[str, int]:
    with get_sessionmaker()() as db:
        stale = expire_stale(db)
        reopened = expire_acceptances(db)
        db.commit()
    if stale or reopened:
        log.info("maintenance: %s stale assessments failed, %s acceptances expired", stale, reopened)
    return {"stale_assessments_failed": stale, "acceptances_expired": reopened}


class MaintenanceThread:
    def __init__(self, interval: int) -> None:
        self._interval = interval
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, name="maintenance", daemon=True)

    def start(self) -> None:
        if self._interval > 0:
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(self._interval):
            try:
                run_once()
            except Exception:
                log.exception("maintenance run failed")


def start_background() -> MaintenanceThread:
    t = MaintenanceThread(get_settings().maintenance_interval_seconds)
    t.start()
    return t
