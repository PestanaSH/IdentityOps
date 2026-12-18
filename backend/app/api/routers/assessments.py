import hashlib
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import Admin, TenantContext, Viewer
from app.config import get_settings
from app.db import get_db
from app.demo.generator import generate
from app.domain import AssessmentSource, AssessmentStatus
from app.models import Assessment
from app.schemas.api import AssessmentOut, DemoAssessmentRequest, LatestAssessments, Page
from app.schemas.collection import CollectionDocument
from app.services import jobs
from app.services.scoping import get_scoped, resolve_assessment

router = APIRouter(prefix="/assessments", tags=["assessments"])


@router.get("", response_model=Page[AssessmentOut])
def list_assessments(
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = 25,
    ctx: TenantContext = Viewer,
    db: Session = Depends(get_db),
) -> Page[AssessmentOut]:
    page, page_size = max(1, page), min(max(1, page_size), 100)
    base = select(Assessment).where(Assessment.tenant_id == ctx.tenant_id)
    total = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = db.scalars(
        base.order_by(Assessment.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    )
    return Page(
        items=[AssessmentOut.model_validate(a) for a in rows], total=total, page=page, page_size=page_size
    )


@router.get("/latest", response_model=LatestAssessments)
def latest_assessments(ctx: TenantContext = Viewer, db: Session = Depends(get_db)) -> LatestAssessments:
    """The latest completed assessment (what dashboards show) and the in-flight one, if any."""
    completed = resolve_assessment(db, ctx.tenant_id, None)
    in_progress = db.scalar(
        select(Assessment)
        .where(Assessment.tenant_id == ctx.tenant_id, Assessment.status == AssessmentStatus.PROCESSING)
        .order_by(Assessment.created_at.desc())
        .limit(1)
    )
    last_failed = db.scalar(
        select(Assessment)
        .where(Assessment.tenant_id == ctx.tenant_id, Assessment.status == AssessmentStatus.FAILED)
        .order_by(Assessment.created_at.desc())
        .limit(1)
    )
    # Only surface a failure that is newer than the latest completed assessment.
    if last_failed and completed and last_failed.created_at < completed.created_at:
        last_failed = None
    return LatestAssessments(
        completed=AssessmentOut.model_validate(completed) if completed else None,
        in_progress=AssessmentOut.model_validate(in_progress) if in_progress else None,
        last_failed=AssessmentOut.model_validate(last_failed) if last_failed else None,
    )


@router.get("/{assessment_id}", response_model=AssessmentOut)
def get_assessment(
    assessment_id: uuid.UUID, ctx: TenantContext = Viewer, db: Session = Depends(get_db)
) -> AssessmentOut:
    return AssessmentOut.model_validate(
        get_scoped(db, Assessment, ctx.tenant_id, assessment_id, "Assessment")
    )


def _submit(
    db: Session,
    response: Response,
    ctx: TenantContext,
    doc: CollectionDocument,
    source: AssessmentSource,
    name: str,
) -> AssessmentOut:
    actor = jobs.Actor(tenant_id=ctx.tenant_id, user_id=ctx.user_id, email=ctx.email, meta=ctx.meta)
    a = jobs.runner().submit(db, actor, doc, source, name)
    response.headers["Location"] = f"/api/v1/assessments/{a.id}"
    return AssessmentOut.model_validate(a)


@router.post("/demo", response_model=AssessmentOut, status_code=202)
def create_demo_assessment(
    body: DemoAssessmentRequest, response: Response, ctx: TenantContext = Admin, db: Session = Depends(get_db)
) -> AssessmentOut:
    """Generate a SYNTHETIC AD dataset and queue it through the normal ingestion pipeline.

    Returns 202 with the assessment in `processing` state; poll `GET /assessments/{id}` (see `Location`).
    """
    if not get_settings().demo_mode_enabled:
        raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Demo mode is disabled")
    seed = int(hashlib.sha256(ctx.tenant_slug.encode()).hexdigest()[:8], 16)
    raw, _ = generate(domain=f"{ctx.tenant_slug}.example", seed=seed)
    doc = CollectionDocument.model_validate(raw)
    return _submit(db, response, ctx, doc, AssessmentSource.DEMO, body.name)


@router.post(
    "/import",
    response_model=AssessmentOut,
    status_code=202,
    openapi_extra={
        "requestBody": {
            "required": True,
            "description": "Collection document, contract v1 (collector/contract/collection-v1.schema.json)",
            "content": {"application/json": {"schema": {"type": "object"}}},
        }
    },
)
async def import_collection(
    request: Request,
    response: Response,
    name: str | None = Query(default=None, max_length=200),
    ctx: TenantContext = Admin,
    db: Session = Depends(get_db),
) -> AssessmentOut:
    """Import a collection document (contract v1) produced by an authorised, read-only collector.

    The body is read and parsed only AFTER authentication/authorisation (the Admin dependency), so
    unauthenticated clients cannot make the server buffer or decode large documents. Processing runs in the
    background: the response is 202 with the assessment in `processing` state.
    """
    raw = await request.body()
    try:
        doc = await run_in_threadpool(CollectionDocument.model_validate_json, raw)
    except ValidationError as exc:
        raise RequestValidationError(exc.errors(include_input=False)) from None
    label = (name or f"Import {doc.environment.domain_dns_name} {doc.collected_at:%Y-%m-%d}")[:200]
    return await run_in_threadpool(_submit, db, response, ctx, doc, AssessmentSource.IMPORT, label)
