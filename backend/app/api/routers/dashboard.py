import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import TenantContext, Viewer
from app.db import get_db
from app.models import Finding
from app.schemas.api import AssessmentOut, CountBy, DashboardSummary, FindingBrief, TrendPoint
from app.services import metrics
from app.services.scoping import resolve_assessment

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/summary", response_model=DashboardSummary)
def summary(
    assessment_id: uuid.UUID | None = None, ctx: TenantContext = Viewer, db: Session = Depends(get_db)
) -> DashboardSummary:
    a = resolve_assessment(db, ctx.tenant_id, assessment_id)
    if a is None:
        return DashboardSummary(
            assessment=None,
            total_identities=0,
            enabled_identities=0,
            disabled_identities=0,
            unknown_status_identities=0,
            privileged_identities=0,
            total_groups=0,
            total_computers=0,
            open_findings=0,
            findings_by_severity=[],
            findings_by_category=[],
            findings_by_status=[],
            top_findings=[],
            recent_findings=[],
            trend=[],
        )
    counts = metrics.identity_counts(db, ctx.tenant_id, a.id)
    return DashboardSummary(
        assessment=AssessmentOut.model_validate(a),
        **counts,
        open_findings=metrics.open_findings(db, ctx.tenant_id, a.id),
        findings_by_severity=[
            CountBy(key=k, count=n)
            for k, n in metrics.severity_distribution(db, ctx.tenant_id, a.id, open_only=True)
        ],
        findings_by_category=[
            CountBy(key=k, count=n)
            for k, n in sorted(
                metrics.finding_counts(db, ctx.tenant_id, a.id, Finding.category, open_only=True),
                key=lambda x: -x[1],
            )
        ],
        findings_by_status=[
            CountBy(key=k, count=n)
            for k, n in metrics.finding_counts(db, ctx.tenant_id, a.id, Finding.status)
        ],
        top_findings=[
            FindingBrief.model_validate(f) for f in metrics.top_findings(db, ctx.tenant_id, a.id, 8)
        ],
        recent_findings=[
            FindingBrief.model_validate(f) for f in metrics.recent_findings(db, ctx.tenant_id, 8)
        ],
        trend=[TrendPoint(**t) for t in metrics.trend(db, ctx.tenant_id)],
    )
