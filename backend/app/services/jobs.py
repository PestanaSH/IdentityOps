"""Background ingestion jobs (in-process worker pool).

Flow:
1. `submit()` runs in the request: it takes slot capacity (429 when full), serialises per tenant with a
   transaction-scoped PostgreSQL advisory lock, refuses a second concurrent ingestion for the tenant (409),
   creates the assessment in `processing` state, commits and hands the document to the pool.
2. `_work()` runs in a worker thread with its own DB session and a cooperative deadline. It normalises,
   persists and detects, then marks the assessment `completed` or `failed` (safe message) and audits it.

A `processing` row is the per-tenant "in flight" marker. Rows left behind by a crashed process are marked
failed once they are older than twice the time limit (on startup and on the next submission).

MVP trade-off: jobs live in process memory. A restart loses queued work (the row is then failed as
stale). A durable queue (e.g. a jobs table polled by a separate worker) is the next step.
"""

from __future__ import annotations

import logging
import threading
import uuid
from concurrent.futures import Future, ThreadPoolExecutor, wait
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, cast

from fastapi import HTTPException, status
from sqlalchemy import CursorResult, func, select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_sessionmaker
from app.detection.limits import deadline
from app.domain import AssessmentSource, AssessmentStatus
from app.models import Assessment
from app.models.base import utcnow
from app.schemas.collection import CollectionDocument
from app.services import audit
from app.services.audit import RequestMeta
from app.services.ingestion import IngestionError, create_assessment, process_assessment

log = logging.getLogger("identityops.jobs")

STALE_MESSAGE = "Processing was interrupted (server restart or crash); run the assessment again"


@dataclass(frozen=True, slots=True)
class Actor:
    tenant_id: uuid.UUID
    user_id: uuid.UUID | None
    email: str | None
    meta: RequestMeta | None


class IngestionRunner:
    def __init__(self, workers: int) -> None:
        self._workers = workers
        self._slots = threading.BoundedSemaphore(workers)
        self._executor: ThreadPoolExecutor | None = None
        self._lock = threading.Lock()
        self._futures: set[Future[None]] = set()

    # ------------------------------------------------------------------ public API
    def submit(
        self, db: Session, actor: Actor, doc: CollectionDocument, source: AssessmentSource, name: str
    ) -> Assessment:
        if not self._slots.acquire(blocking=False):
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                detail="The server is busy processing other assessments, retry later",
                headers={"Retry-After": "30"},
            )
        handed_off = False
        try:
            db.execute(select(func.pg_advisory_xact_lock(func.hashtext(f"ingest:{actor.tenant_id}"))))
            expire_stale(db, tenant_id=actor.tenant_id)
            busy = db.scalar(
                select(func.count())
                .select_from(Assessment)
                .where(
                    Assessment.tenant_id == actor.tenant_id, Assessment.status == AssessmentStatus.PROCESSING
                )
            )
            if busy:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    detail="An assessment for this organisation is already being processed",
                    headers={"Retry-After": "30"},
                )
            try:
                a = create_assessment(
                    db, tenant_id=actor.tenant_id, user_id=actor.user_id, doc=doc, source=source, name=name
                )
            except IngestionError as exc:
                raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from None
            db.commit()  # releases the advisory lock; the processing row now marks the tenant as busy
            try:
                fut = self._pool().submit(self._work, a.id, actor, doc, source)
            except RuntimeError:  # pool shut down (process stopping)
                a.status, a.error_message, a.completed_at = AssessmentStatus.FAILED, STALE_MESSAGE, utcnow()
                db.commit()
                raise HTTPException(
                    status.HTTP_503_SERVICE_UNAVAILABLE, detail="Server is shutting down, retry later"
                ) from None
            handed_off = True
            with self._lock:
                self._futures.add(fut)
            fut.add_done_callback(self._forget)
            return a
        finally:
            if not handed_off:
                self._slots.release()

    def wait_idle(self, timeout: float = 60) -> bool:
        """Block until every submitted job has finished (tests, graceful shutdown)."""
        with self._lock:
            pending = set(self._futures)
        if not pending:
            return True
        _, not_done = wait(pending, timeout=timeout)
        return not not_done

    def shutdown(self) -> None:
        with self._lock:
            ex, self._executor = self._executor, None
        if ex is not None:
            ex.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------ internals
    def _pool(self) -> ThreadPoolExecutor:
        with self._lock:
            if self._executor is None:
                self._executor = ThreadPoolExecutor(max_workers=self._workers, thread_name_prefix="ingest")
            return self._executor

    def _forget(self, fut: Future[None]) -> None:
        with self._lock:
            self._futures.discard(fut)

    def _work(
        self, assessment_id: uuid.UUID, actor: Actor, doc: CollectionDocument, source: AssessmentSource
    ) -> None:
        settings = get_settings()
        try:
            with get_sessionmaker()() as db:
                try:
                    a = db.get(Assessment, assessment_id)
                    if a is None or a.status != AssessmentStatus.PROCESSING:
                        return  # deleted, or failed as stale meanwhile
                    with deadline(settings.ingest_timeout_seconds):
                        process_assessment(db, a, doc)
                    self._audit(db, actor, source, a, outcome="success")
                    db.commit()
                except IngestionError as exc:
                    db.rollback()
                    self._fail(db, actor, source, assessment_id, str(exc))
                except Exception:
                    log.exception("ingestion job %s failed", assessment_id)
                    db.rollback()
                    self._fail(
                        db, actor, source, assessment_id, "Internal error while processing the assessment"
                    )
        finally:
            self._slots.release()

    def _fail(
        self, db: Session, actor: Actor, source: AssessmentSource, assessment_id: uuid.UUID, message: str
    ) -> None:
        a = db.get(Assessment, assessment_id)
        if a is None:
            return
        a.status = AssessmentStatus.FAILED
        a.error_message = message[:500]
        a.completed_at = utcnow()
        self._audit(db, actor, source, a, outcome="failure", error=message)
        db.commit()

    @staticmethod
    def _audit(
        db: Session,
        actor: Actor,
        source: AssessmentSource,
        a: Assessment,
        *,
        outcome: str,
        error: str | None = None,
    ) -> None:
        details: dict[str, object] = {"environment": a.environment_id, "synthetic": a.is_synthetic}
        if error:
            details["error"] = error
        else:
            details["stats"] = a.stats
        audit.record(
            db,
            action=f"assessment.{source.value}",
            outcome=outcome,
            tenant_id=actor.tenant_id,
            actor_user_id=actor.user_id,
            actor_email=actor.email,
            target_type="assessment",
            target_id=a.id,
            meta=actor.meta,
            details=details,
        )


def expire_stale(db: Session, *, tenant_id: uuid.UUID | None = None) -> int:
    """Fail `processing` assessments older than twice the time limit (left behind by a dead process)."""
    cutoff = utcnow() - timedelta(seconds=2 * get_settings().ingest_timeout_seconds)
    stmt = (
        update(Assessment)
        .where(Assessment.status == AssessmentStatus.PROCESSING, Assessment.created_at < cutoff)
        .values(status=AssessmentStatus.FAILED, error_message=STALE_MESSAGE, completed_at=utcnow())
    )
    if tenant_id is not None:
        stmt = stmt.where(Assessment.tenant_id == tenant_id)
    result = cast(CursorResult[Any], db.execute(stmt))
    return result.rowcount or 0


_runner: IngestionRunner | None = None
_runner_lock = threading.Lock()


def runner() -> IngestionRunner:
    global _runner
    with _runner_lock:
        if _runner is None:
            _runner = IngestionRunner(get_settings().ingest_workers)
        return _runner
