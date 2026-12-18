"""Aggregations shared by the dashboard and reports. Every query is filtered by tenant_id."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.domain import SEVERITY_ORDER, AssessmentStatus, FindingStatus
from app.models import Assessment, Computer, Finding, Group, Identity

OPEN_STATES = (FindingStatus.OPEN, FindingStatus.UNDER_INVESTIGATION)


def identity_counts(db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID) -> dict[str, int]:
    row = db.execute(
        select(
            func.count(),
            func.count().filter(Identity.enabled.is_(True)),
            func.count().filter(Identity.enabled.is_(False)),
            func.count().filter(Identity.enabled.is_(None)),
            func.count().filter(Identity.is_privileged.is_(True)),
        ).where(Identity.tenant_id == tenant_id, Identity.assessment_id == assessment_id)
    ).one()
    groups = db.scalar(
        select(func.count())
        .select_from(Group)
        .where(Group.tenant_id == tenant_id, Group.assessment_id == assessment_id)
    )
    computers = db.scalar(
        select(func.count())
        .select_from(Computer)
        .where(Computer.tenant_id == tenant_id, Computer.assessment_id == assessment_id)
    )
    return {
        "total_identities": row[0],
        "enabled_identities": row[1],
        "disabled_identities": row[2],
        "unknown_status_identities": row[3],
        "privileged_identities": row[4],
        "total_groups": groups or 0,
        "total_computers": computers or 0,
    }


def finding_counts(
    db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID, column: Any, open_only: bool = False
) -> list[tuple[str, int]]:
    q = select(column, func.count()).where(
        Finding.tenant_id == tenant_id, Finding.assessment_id == assessment_id
    )
    if open_only:
        q = q.where(Finding.status.in_(OPEN_STATES))
    rows = db.execute(q.group_by(column)).all()
    return [(getattr(k, "value", str(k)), n) for k, n in rows]


def severity_distribution(
    db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID, open_only: bool = False
) -> list[tuple[str, int]]:
    counts = dict(finding_counts(db, tenant_id, assessment_id, Finding.severity, open_only))
    return [(s.value, counts.get(s.value, 0)) for s in reversed(SEVERITY_ORDER)]


def open_findings(db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID) -> int:
    return (
        db.scalar(
            select(func.count())
            .select_from(Finding)
            .where(
                Finding.tenant_id == tenant_id,
                Finding.assessment_id == assessment_id,
                Finding.status.in_(OPEN_STATES),
            )
        )
        or 0
    )


def severity_rank_expr() -> Any:
    return case({s.value: i for i, s in enumerate(SEVERITY_ORDER)}, value=Finding.severity, else_=-1)


def top_findings(
    db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID, limit: int = 10
) -> list[Finding]:
    return list(
        db.scalars(
            select(Finding)
            .where(
                Finding.tenant_id == tenant_id,
                Finding.assessment_id == assessment_id,
                Finding.status.in_(OPEN_STATES),
            )
            .order_by(Finding.score.desc(), severity_rank_expr().desc(), Finding.object_label)
            .limit(limit)
        )
    )


def recent_findings(db: Session, tenant_id: uuid.UUID, limit: int = 8) -> list[Finding]:
    """Findings whose fingerprint did not exist in any earlier assessment = newly detected risks."""
    latest = db.scalar(
        select(Assessment)
        .where(Assessment.tenant_id == tenant_id, Assessment.status == AssessmentStatus.COMPLETED)
        .order_by(Assessment.created_at.desc())
        .limit(1)
    )
    if latest is None:
        return []
    earlier = (
        select(Finding.fingerprint)
        .join(Assessment, Assessment.id == Finding.assessment_id)
        .where(Finding.tenant_id == tenant_id, Assessment.created_at < latest.created_at)
    )
    return list(
        db.scalars(
            select(Finding)
            .where(
                Finding.tenant_id == tenant_id,
                Finding.assessment_id == latest.id,
                Finding.fingerprint.not_in(earlier),
            )
            .order_by(Finding.score.desc(), Finding.detected_at.desc())
            .limit(limit)
        )
    )


def trend(db: Session, tenant_id: uuid.UUID, limit: int = 12) -> list[dict[str, Any]]:
    assessments = list(
        db.scalars(
            select(Assessment)
            .where(Assessment.tenant_id == tenant_id, Assessment.status == AssessmentStatus.COMPLETED)
            .order_by(Assessment.created_at.desc())
            .limit(limit)
        )
    )[::-1]
    out = []
    for a in assessments:
        by_sev = dict(finding_counts(db, tenant_id, a.id, Finding.severity))
        out.append(
            {
                "assessment_id": a.id,
                "assessment_name": a.name,
                "collected_at": a.collected_at,
                "total_findings": sum(by_sev.values()),
                "by_severity": by_sev,
            }
        )
    return out
