import uuid

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy.orm import Session

from app.api.deps import TenantContext, Viewer
from app.db import get_db
from app.models import Assessment
from app.schemas.api import AssessmentOut, CountBy, ExecutiveReport, FindingBrief
from app.security.throttle import SlidingWindowLimiter
from app.services import audit, reports
from app.services.scoping import resolve_assessment

router = APIRouter(prefix="/reports", tags=["reports"])


_export_limiter = SlidingWindowLimiter(10, 60)  # per user: report generation is CPU-heavy


def _check_export_rate(ctx: TenantContext) -> None:
    if not _export_limiter.hit(str(ctx.user_id)):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many exports, retry in a minute",
            headers={"Retry-After": "60"},
        )


def _assessment(db: Session, ctx: TenantContext, assessment_id: uuid.UUID | None) -> Assessment:
    a = resolve_assessment(db, ctx.tenant_id, assessment_id)
    if a is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="No completed assessment available")
    return a


def _audit_export(db: Session, ctx: TenantContext, a: Assessment, kind: str) -> None:
    audit.record(
        db,
        action="report.exported",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        target_type="assessment",
        target_id=a.id,
        meta=ctx.meta,
        details={"format": kind},
    )
    db.commit()


def _download(content: bytes | str, media_type: str, filename: str) -> Response:
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/executive", response_model=ExecutiveReport)
def executive(
    assessment_id: uuid.UUID | None = None, ctx: TenantContext = Viewer, db: Session = Depends(get_db)
) -> ExecutiveReport:
    a = _assessment(db, ctx, assessment_id)
    data = reports.executive_data(db, ctx.tenant_name, ctx.tenant_id, a)
    return ExecutiveReport(
        generated_at=data["generated_at"],
        tenant=data["tenant"],
        assessment=AssessmentOut.model_validate(a),
        totals=data["totals"],
        findings_by_severity=[CountBy(**x) for x in data["findings_by_severity"]],
        findings_by_category=[CountBy(**x) for x in data["findings_by_category"]],
        findings_by_rule=data["findings_by_rule"],
        top_findings=[FindingBrief.model_validate(f) for f in data["top_findings"]],
        key_messages=data["key_messages"],
        methodology=data["methodology"],
        limitations=data["limitations"],
        recommendations=data["recommendations"],
    )


@router.get("/executive.pdf", response_class=Response)
def executive_pdf(
    assessment_id: uuid.UUID | None = None, ctx: TenantContext = Viewer, db: Session = Depends(get_db)
) -> Response:
    _check_export_rate(ctx)
    a = _assessment(db, ctx, assessment_id)
    pdf = reports.executive_pdf(reports.executive_data(db, ctx.tenant_name, ctx.tenant_id, a))
    _audit_export(db, ctx, a, "executive_pdf")
    return _download(pdf, "application/pdf", reports.report_filename(a, "executive", "pdf"))


@router.get("/technical.pdf", response_class=Response)
def technical_pdf(
    assessment_id: uuid.UUID | None = None, ctx: TenantContext = Viewer, db: Session = Depends(get_db)
) -> Response:
    _check_export_rate(ctx)
    a = _assessment(db, ctx, assessment_id)
    data = reports.executive_data(db, ctx.tenant_name, ctx.tenant_id, a)
    pdf = reports.technical_pdf(db, data, ctx.tenant_id)
    _audit_export(db, ctx, a, "technical_pdf")
    return _download(pdf, "application/pdf", reports.report_filename(a, "technical", "pdf"))


@router.get("/findings.csv", response_class=Response)
def findings_csv(
    assessment_id: uuid.UUID | None = None, ctx: TenantContext = Viewer, db: Session = Depends(get_db)
) -> Response:
    _check_export_rate(ctx)
    a = _assessment(db, ctx, assessment_id)
    content = "﻿" + reports.findings_csv(db, ctx.tenant_id, a)  # BOM for Excel UTF-8 detection
    _audit_export(db, ctx, a, "findings_csv")
    return _download(
        content.encode("utf-8"), "text/csv; charset=utf-8", reports.report_filename(a, "findings", "csv")
    )
