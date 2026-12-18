"""Tenant-scoped lookups. Cross-tenant ids resolve to 404 (never 403) to avoid existence oracles."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain import AssessmentStatus
from app.models import Assessment


def not_found(what: str = "Resource") -> HTTPException:
    return HTTPException(status.HTTP_404_NOT_FOUND, detail=f"{what} not found")


def get_scoped[M](db: Session, model: type[M], tenant_id: uuid.UUID, obj_id: uuid.UUID, what: str) -> M:
    m: Any = model
    obj = db.scalar(select(model).where(m.id == obj_id, m.tenant_id == tenant_id))
    if obj is None:
        raise not_found(what)
    return obj


def resolve_assessment(
    db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID | None
) -> Assessment | None:
    """Explicit assessment (must belong to tenant) or the tenant's latest completed one."""
    if assessment_id is not None:
        a = get_scoped(db, Assessment, tenant_id, assessment_id, "Assessment")
        if a.status != AssessmentStatus.COMPLETED:
            raise HTTPException(status.HTTP_409_CONFLICT, detail="Assessment is not completed")
        return a
    return db.scalar(
        select(Assessment)
        .where(Assessment.tenant_id == tenant_id, Assessment.status == AssessmentStatus.COMPLETED)
        .order_by(Assessment.created_at.desc())
        .limit(1)
    )
