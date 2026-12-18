import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import Analyst, TenantContext, Viewer
from app.api.routers.directory import like_pattern
from app.db import get_db
from app.domain import Confidence, FindingStatus, RiskCategory, Severity
from app.models import DetectionRule, Finding, FindingNote, FindingStatusHistory, User
from app.schemas.api import (
    FindingBrief,
    FindingDetail,
    FindingNoteOut,
    NoteCreateRequest,
    Page,
    StatusChangeRequest,
    StatusHistoryOut,
)
from app.services import findings as findings_service
from app.services.metrics import severity_rank_expr
from app.services.scoping import get_scoped, resolve_assessment

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("", response_model=Page[FindingBrief])
def list_findings(
    assessment_id: uuid.UUID | None = None,
    severity: list[Severity] | None = Query(default=None),
    category: list[RiskCategory] | None = Query(default=None),
    status: list[FindingStatus] | None = Query(default=None),
    confidence: list[Confidence] | None = Query(default=None),
    rule_id: str | None = Query(default=None, max_length=32),
    identity_id: uuid.UUID | None = None,
    q: str | None = Query(default=None, max_length=200),
    sort: Literal["score", "severity", "detected", "account"] = "score",
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = 50,
    ctx: TenantContext = Viewer,
    db: Session = Depends(get_db),
) -> Page[FindingBrief]:
    page, page_size = max(1, page), min(max(1, page_size), 200)
    a = resolve_assessment(db, ctx.tenant_id, assessment_id)
    if a is None:
        return Page(items=[], total=0, page=page, page_size=page_size)
    stmt = select(Finding).where(Finding.tenant_id == ctx.tenant_id, Finding.assessment_id == a.id)
    if severity:
        stmt = stmt.where(Finding.severity.in_(severity))
    if category:
        stmt = stmt.where(Finding.category.in_(category))
    if status:
        stmt = stmt.where(Finding.status.in_(status))
    if confidence:
        stmt = stmt.where(Finding.confidence.in_(confidence))
    if rule_id:
        stmt = stmt.where(Finding.rule_id == rule_id)
    if identity_id:
        stmt = stmt.where(Finding.identity_id == identity_id)
    if q:
        pat = like_pattern(q.strip())
        stmt = stmt.where(
            or_(Finding.object_label.ilike(pat, escape="\\"), Finding.title.ilike(pat, escape="\\"))
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    order = {
        "score": [Finding.score.desc(), severity_rank_expr().desc(), Finding.object_label],
        "severity": [severity_rank_expr().desc(), Finding.score.desc(), Finding.object_label],
        "detected": [Finding.detected_at.desc(), Finding.score.desc()],
        "account": [func.lower(Finding.object_label), Finding.rule_id],
    }[sort]
    rows = db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size))
    return Page(
        items=[FindingBrief.model_validate(f) for f in rows], total=total, page=page, page_size=page_size
    )


def _detail(db: Session, ctx: TenantContext, finding: Finding) -> FindingDetail:
    out = FindingDetail.model_validate(finding)
    out.rule_name = db.scalar(select(DetectionRule.name).where(DetectionRule.rule_id == finding.rule_id))
    notes = db.execute(
        select(FindingNote, User.full_name)
        .outerjoin(User, User.id == FindingNote.author_id)
        .where(FindingNote.tenant_id == ctx.tenant_id, FindingNote.finding_id == finding.id)
        .order_by(FindingNote.created_at)
    ).all()
    out.notes = [
        FindingNoteOut(id=n.id, body=n.body, author_name=name, created_at=n.created_at) for n, name in notes
    ]
    hist = db.execute(
        select(FindingStatusHistory, User.full_name)
        .outerjoin(User, User.id == FindingStatusHistory.changed_by)
        .where(FindingStatusHistory.tenant_id == ctx.tenant_id, FindingStatusHistory.finding_id == finding.id)
        .order_by(FindingStatusHistory.changed_at)
    ).all()
    out.history = [
        StatusHistoryOut(
            id=h.id,
            from_status=h.from_status,
            to_status=h.to_status,
            reason=h.reason,
            changed_by_name=name or ("system" if h.changed_by is None else None),
            changed_at=h.changed_at,
        )
        for h, name in hist
    ]
    return out


@router.get("/{finding_id}", response_model=FindingDetail)
def get_finding(
    finding_id: uuid.UUID, ctx: TenantContext = Viewer, db: Session = Depends(get_db)
) -> FindingDetail:
    return _detail(db, ctx, get_scoped(db, Finding, ctx.tenant_id, finding_id, "Finding"))


@router.patch("/{finding_id}/status", response_model=FindingDetail)
def change_status(
    finding_id: uuid.UUID,
    body: StatusChangeRequest,
    ctx: TenantContext = Analyst,
    db: Session = Depends(get_db),
) -> FindingDetail:
    finding = get_scoped(db, Finding, ctx.tenant_id, finding_id, "Finding")
    findings_service.change_status(db, ctx, finding, body.status, body.reason, body.accepted_until)
    db.commit()
    return _detail(db, ctx, finding)


@router.post("/{finding_id}/notes", response_model=FindingDetail, status_code=201)
def add_note(
    finding_id: uuid.UUID,
    body: NoteCreateRequest,
    ctx: TenantContext = Analyst,
    db: Session = Depends(get_db),
) -> FindingDetail:
    finding = get_scoped(db, Finding, ctx.tenant_id, finding_id, "Finding")
    findings_service.add_note(db, ctx, finding, body.body)
    db.commit()
    return _detail(db, ctx, finding)
