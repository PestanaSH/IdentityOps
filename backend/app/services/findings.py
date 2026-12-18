"""Findings investigation workflow: status changes (with history + audit) and analyst notes.

IdentityOps never remediates: a status is the analyst's assertion about the investigation, nothing more.
"""

from __future__ import annotations

from datetime import UTC, date, datetime, time, timedelta

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import TenantContext
from app.config import get_settings
from app.domain import AssessmentStatus, FindingStatus, Role, Severity
from app.models import Assessment, Finding, FindingNote, FindingStatusHistory
from app.models.base import utcnow
from app.services import audit

REASON_REQUIRED = {FindingStatus.ACCEPTED_RISK, FindingStatus.RESOLVED}
MIN_REASON_LENGTH = 10


def acceptance_deadline(requested: date | None, today: date) -> datetime:
    """Validate an acceptance end date (inclusive) and return the instant it lapses (next midnight UTC)."""
    settings = get_settings()
    until = requested or today + timedelta(days=settings.acceptance_default_days)
    if until <= today:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, detail="accepted_until must be in the future"
        )
    if until > today + timedelta(days=settings.acceptance_max_days):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"accepted_until can be at most {settings.acceptance_max_days} days from today",
        )
    return datetime.combine(until + timedelta(days=1), time.min, tzinfo=UTC)


def change_status(
    db: Session,
    ctx: TenantContext,
    finding: Finding,
    new_status: FindingStatus,
    reason: str | None,
    accepted_until: date | None = None,
) -> FindingStatusHistory:
    if finding.tenant_id != ctx.tenant_id:  # defence in depth; callers already scope the lookup
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Finding not found")
    if new_status == finding.status:
        raise HTTPException(status.HTTP_409_CONFLICT, detail="Finding already has this status")
    if new_status in REASON_REQUIRED and (not reason or len(reason) < MIN_REASON_LENGTH):
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"A justification of at least {MIN_REASON_LENGTH} characters is required for "
            f"'{new_status.value}'",
        )
    if (
        new_status in (FindingStatus.ACCEPTED_RISK, FindingStatus.RESOLVED)
        and finding.severity in (Severity.CRITICAL, Severity.HIGH)
        and not ctx.has_role(Role.ADMIN)
    ):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            detail="Only administrators can accept or resolve critical or high severity findings",
        )
    if accepted_until is not None and new_status != FindingStatus.ACCEPTED_RISK:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, detail="accepted_until applies only to 'accepted_risk'"
        )
    old = finding.status
    now = utcnow()
    finding.accepted_until = (
        acceptance_deadline(accepted_until, now.date()) if new_status == FindingStatus.ACCEPTED_RISK else None
    )
    finding.status = new_status
    finding.updated_at = now
    entry = FindingStatusHistory(
        tenant_id=ctx.tenant_id,
        finding_id=finding.id,
        from_status=old,
        to_status=new_status,
        reason=reason,
        changed_by=ctx.user_id,
        changed_at=now,
    )
    db.add(entry)
    audit.record(
        db,
        action="finding.status_changed",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        target_type="finding",
        target_id=finding.id,
        meta=ctx.meta,
        details={
            "from": old.value,
            "to": new_status.value,
            "rule_id": finding.rule_id,
            **({"accepted_until": finding.accepted_until.isoformat()} if finding.accepted_until else {}),
        },
    )
    return entry


def add_note(db: Session, ctx: TenantContext, finding: Finding, body: str) -> FindingNote:
    if finding.tenant_id != ctx.tenant_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Finding not found")
    note = FindingNote(tenant_id=ctx.tenant_id, finding_id=finding.id, author_id=ctx.user_id, body=body)
    db.add(note)
    finding.updated_at = utcnow()
    audit.record(
        db,
        action="finding.note_added",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        target_type="finding",
        target_id=finding.id,
        meta=ctx.meta,
        details={"length": len(body)},
    )
    return note


def expire_acceptances(db: Session, *, now: datetime | None = None, limit: int = 5_000) -> int:
    """Reopen accepted risks whose validity has lapsed (system action, recorded in history and audit).

    Only findings of each environment's latest completed assessment are touched: older assessments are
    history, and carry-over already ignores expired acceptances. Safe to run concurrently on several
    replicas (`FOR UPDATE SKIP LOCKED`). Does not commit.
    """
    now = now or utcnow()
    latest = (
        select(Assessment.id)
        .where(Assessment.status == AssessmentStatus.COMPLETED)
        .distinct(Assessment.tenant_id, Assessment.environment_id)
        .order_by(Assessment.tenant_id, Assessment.environment_id, Assessment.created_at.desc())
    )
    findings = db.scalars(
        select(Finding)
        .where(
            Finding.status == FindingStatus.ACCEPTED_RISK,
            Finding.accepted_until.is_not(None),
            Finding.accepted_until <= now,
            Finding.assessment_id.in_(latest.scalar_subquery()),
        )
        .limit(limit)
        .with_for_update(skip_locked=True)
    ).all()
    for f in findings:
        lapsed = f.accepted_until
        f.status = FindingStatus.OPEN
        f.accepted_until = None
        f.updated_at = now
        db.add(
            FindingStatusHistory(
                tenant_id=f.tenant_id,
                finding_id=f.id,
                from_status=FindingStatus.ACCEPTED_RISK,
                to_status=FindingStatus.OPEN,
                reason=f"Risk acceptance expired ({lapsed:%Y-%m-%d %H:%M} UTC); re-review required",
                changed_by=None,
                changed_at=now,
            )
        )
        audit.record(
            db,
            action="finding.acceptance_expired",
            tenant_id=f.tenant_id,
            target_type="finding",
            target_id=f.id,
            details={"rule_id": f.rule_id, "accepted_until": lapsed.isoformat() if lapsed else None},
        )
    return len(findings)
