"""Background ingestion jobs, risk-acceptance expiry and the OpenAPI error contract."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta

import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.config import get_settings
from app.demo.generator import generate
from app.domain import AssessmentSource, AssessmentStatus, FindingStatus, Role
from app.models import Assessment, AuditEvent, Finding, FindingStatusHistory
from app.schemas.collection import CollectionDocument
from app.services import jobs
from app.services.findings import expire_acceptances
from app.services.ingestion import ingest_collection
from tests.conftest import FIXED_NOW, ApiClient, TenantFixture, make_tenant, wait_for_assessment


def _processing_row(db: Session, tenant_id, created_at: datetime | None = None) -> Assessment:  # type: ignore[no-untyped-def]
    a = Assessment(
        tenant_id=tenant_id,
        name="in flight",
        environment_id="x.example",
        source=AssessmentSource.IMPORT,
        status=AssessmentStatus.PROCESSING,
        collected_at=FIXED_NOW,
        collector_name="t",
        collector_version="1",
        contract_version="1.0",
    )
    if created_at:
        a.created_at = created_at
    db.add(a)
    db.commit()
    return a


# ------------------------------------------------------------------------------------ jobs
def test_second_ingestion_for_same_tenant_is_rejected(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "busy", with_data=False)
    _processing_row(db, t.tenant.id)
    r = ApiClient(app, t.users[Role.ADMIN].email).post("/api/v1/assessments/demo", json={})
    assert r.status_code == 409 and r.headers["retry-after"]


def test_other_tenants_are_not_blocked_by_an_ingestion(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    a = make_tenant(db, "busy", with_data=False)
    b = make_tenant(db, "free", with_data=False)
    _processing_row(db, a.tenant.id)
    c = ApiClient(app, b.users[Role.ADMIN].email)
    r = c.post("/api/v1/assessments/demo", json={})
    assert r.status_code == 202
    assert wait_for_assessment(c, r.json()["id"])["status"] == "completed"


def test_stale_processing_row_is_failed_and_does_not_block(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "stale", with_data=False)
    old = datetime.now(UTC) - timedelta(seconds=3 * get_settings().ingest_timeout_seconds)
    stale = _processing_row(db, t.tenant.id, created_at=old)
    c = ApiClient(app, t.users[Role.ADMIN].email)
    r = c.post("/api/v1/assessments/demo", json={})
    assert r.status_code == 202
    db.expire_all()
    s = db.get(Assessment, stale.id)
    assert s.status == AssessmentStatus.FAILED and "interrupted" in (s.error_message or "")
    wait_for_assessment(c, r.json()["id"])


def test_server_busy_returns_429(app, db: Session, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "full", with_data=False)
    full = jobs.IngestionRunner(1)
    assert full._slots.acquire(blocking=False)  # simulate a running job
    monkeypatch.setattr(jobs, "_runner", full)
    r = ApiClient(app, t.users[Role.ADMIN].email).post("/api/v1/assessments/demo", json={})
    assert r.status_code == 429 and r.headers["retry-after"]
    assert db.scalar(select(Assessment).where(Assessment.tenant_id == t.tenant.id)) is None


def test_processing_time_limit_fails_the_assessment(app, db: Session, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(get_settings(), "ingest_timeout_seconds", 1e-9)
    t = make_tenant(db, "slow", with_data=False)
    c = ApiClient(app, t.users[Role.ADMIN].email)
    r = c.post("/api/v1/assessments/demo", json={})
    body = wait_for_assessment(c, r.json()["id"])
    assert body["status"] == "failed" and "time limit" in body["error_message"]
    # nothing from the failed run is left behind
    assert db.scalar(select(Finding).where(Finding.tenant_id == t.tenant.id)) is None


def test_latest_endpoint_separates_completed_and_in_progress(
    app, db: Session, tenant_a: TenantFixture
) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.VIEWER].email)
    first = c.get("/api/v1/assessments/latest").json()
    assert first["completed"]["status"] == "completed" and first["in_progress"] is None
    _processing_row(db, tenant_a.tenant.id)
    second = c.get("/api/v1/assessments/latest").json()
    assert second["in_progress"]["status"] == "processing"
    assert second["completed"]["id"] == first["completed"]["id"]
    # dashboards keep using the completed snapshot while a new one is processing
    assert c.get("/api/v1/dashboard/summary").json()["assessment"]["id"] == first["completed"]["id"]


def test_latest_endpoint_is_tenant_scoped(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    other = make_tenant(db, "other", with_data=False)
    _processing_row(db, tenant_a.tenant.id)
    body = ApiClient(app, other.users[Role.VIEWER].email).get("/api/v1/assessments/latest").json()
    assert body == {"completed": None, "in_progress": None, "last_failed": None}


# ------------------------------------------------------------------------------------ acceptance expiry
def _finding(c: ApiClient, severity: str = "medium") -> dict:  # type: ignore[type-arg]
    return c.get(f"/api/v1/findings?severity={severity}&status=open&page_size=1").json()["items"][0]


def test_acceptance_defaults_to_configured_validity(app, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.ANALYST].email)
    f = _finding(c)
    r = c.patch(
        f"/api/v1/findings/{f['id']}/status",
        json={"status": "accepted_risk", "reason": "Compensating control."},
    )
    assert r.status_code == 200
    until = datetime.fromisoformat(r.json()["accepted_until"])
    expected = date.today() + timedelta(days=get_settings().acceptance_default_days + 1)
    assert until.date() == expected


def test_acceptance_date_is_validated(app, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.ANALYST].email)
    fid = _finding(c)["id"]
    url = f"/api/v1/findings/{fid}/status"
    body = {"status": "accepted_risk", "reason": "Compensating control."}
    past = (date.today() - timedelta(days=1)).isoformat()
    too_far = (date.today() + timedelta(days=get_settings().acceptance_max_days + 1)).isoformat()
    assert c.patch(url, json={**body, "accepted_until": past}).status_code == 422
    assert c.patch(url, json={**body, "accepted_until": too_far}).status_code == 422
    assert c.patch(url, json={"status": "under_investigation", "accepted_until": too_far}).status_code == 422
    ok = (date.today() + timedelta(days=30)).isoformat()
    r = c.patch(url, json={**body, "accepted_until": ok})
    assert r.status_code == 200 and r.json()["accepted_until"].startswith(
        (date.today() + timedelta(days=31)).isoformat()
    )
    # leaving accepted_risk clears the expiry
    r = c.patch(url, json={"status": "under_investigation"})
    assert r.json()["accepted_until"] is None


def test_expired_acceptance_is_reopened_with_history_and_audit(
    app, db: Session, tenant_a: TenantFixture
) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.ANALYST].email)
    fid = _finding(c)["id"]
    c.patch(
        f"/api/v1/findings/{fid}/status", json={"status": "accepted_risk", "reason": "Compensating control."}
    )
    db.execute(
        update(Finding).where(Finding.id == fid).values(accepted_until=datetime.now(UTC) - timedelta(hours=1))
    )
    db.commit()
    assert expire_acceptances(db) == 1
    db.commit()
    detail = c.get(f"/api/v1/findings/{fid}").json()
    assert detail["status"] == "open" and detail["accepted_until"] is None
    assert detail["history"][-1]["reason"].startswith("Risk acceptance expired")
    ev = db.scalar(select(AuditEvent).where(AuditEvent.action == "finding.acceptance_expired"))
    assert ev is not None and ev.tenant_id == tenant_a.tenant.id
    assert expire_acceptances(db) == 0  # idempotent


def test_expiry_sweep_leaves_older_assessments_untouched(db: Session, tenant_a: TenantFixture) -> None:
    old = db.scalar(select(Finding).where(Finding.tenant_id == tenant_a.tenant.id).limit(1))
    old.status = FindingStatus.ACCEPTED_RISK
    old.accepted_until = datetime.now(UTC) - timedelta(days=1)
    db.commit()
    raw, _ = generate(domain="alpha.example", seed=len("alpha"), now=FIXED_NOW, scale=0.6)
    ingest_collection(
        db,
        tenant_id=tenant_a.tenant.id,
        user_id=None,
        doc=CollectionDocument.model_validate(raw),
        source=AssessmentSource.DEMO,
        name="newer",
    )
    db.commit()
    assert expire_acceptances(db) == 0
    db.refresh(old)
    assert old.status == FindingStatus.ACCEPTED_RISK  # history stays as it was


@pytest.mark.parametrize("expired", [True, False])
def test_carry_over_respects_expiry(db: Session, tenant_a: TenantFixture, expired: bool) -> None:
    f = db.scalar(
        select(Finding).where(Finding.tenant_id == tenant_a.tenant.id, Finding.rule_id == "IO-AD-005")
    )
    f.status = FindingStatus.ACCEPTED_RISK
    f.accepted_until = datetime.now(UTC) + (timedelta(days=-1) if expired else timedelta(days=10))
    db.add(
        FindingStatusHistory(
            tenant_id=tenant_a.tenant.id, finding_id=f.id, to_status=FindingStatus.ACCEPTED_RISK, reason="ok"
        )
    )
    db.commit()
    raw, _ = generate(domain="alpha.example", seed=len("alpha"), now=FIXED_NOW, scale=0.6)
    new = ingest_collection(
        db,
        tenant_id=tenant_a.tenant.id,
        user_id=None,
        doc=CollectionDocument.model_validate(raw),
        source=AssessmentSource.DEMO,
        name="next",
    )
    db.commit()
    carried = db.scalars(
        select(Finding).where(Finding.assessment_id == new.id, Finding.status == FindingStatus.ACCEPTED_RISK)
    ).all()
    if expired:
        assert carried == []
    else:
        assert len(carried) == 1 and carried[0].accepted_until == f.accepted_until


# ------------------------------------------------------------------------------------ OpenAPI contract
def test_openapi_declares_error_envelope(app) -> None:  # type: ignore[no-untyped-def]
    spec = app.openapi()
    for path, ops in spec["paths"].items():
        if "/health/" in path:
            continue
        for op in ops.values():
            for code in ("401", "403", "404", "422", "429"):
                ref = op["responses"][code]["content"]["application/json"]["schema"]["$ref"]
                assert ref.endswith("/ErrorResponse"), (path, code)
    assert "HTTPValidationError" not in spec["components"]["schemas"]
