"""Dashboard, Identity Explorer, findings investigation, reports and ingestion workflows."""

from __future__ import annotations

import csv
import io

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.demo.generator import generate
from app.domain import FindingStatus, Role
from app.models import AuditEvent, Finding, FindingStatusHistory, Identity
from tests.conftest import FIXED_NOW, ApiClient, TenantFixture, make_tenant, wait_for_assessment


# ------------------------------------------------------------------------------------ dashboard
def test_dashboard_matches_database(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    d = ApiClient(app, tenant_a.users[Role.VIEWER].email).get("/api/v1/dashboard/summary").json()
    tid, aid = tenant_a.tenant.id, tenant_a.assessment.id  # type: ignore[union-attr]
    assert d["total_identities"] == db.scalar(
        select(func.count())
        .select_from(Identity)
        .where(Identity.tenant_id == tid, Identity.assessment_id == aid)
    )
    assert d["privileged_identities"] == db.scalar(
        select(func.count())
        .select_from(Identity)
        .where(Identity.tenant_id == tid, Identity.is_privileged.is_(True))
    )
    assert d["open_findings"] == db.scalar(
        select(func.count())
        .select_from(Finding)
        .where(Finding.tenant_id == tid, Finding.status == FindingStatus.OPEN)
    )
    assert sum(x["count"] for x in d["findings_by_severity"]) == d["open_findings"]
    assert (
        d["enabled_identities"] + d["disabled_identities"] + d["unknown_status_identities"]
        == d["total_identities"]
    )
    scores = [f["score"] for f in d["top_findings"]]
    assert scores == sorted(scores, reverse=True)
    assert d["assessment"]["is_synthetic"] is True


def test_dashboard_empty_tenant(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "empty", with_data=False)
    d = ApiClient(app, t.users[Role.VIEWER].email).get("/api/v1/dashboard/summary").json()
    assert d["assessment"] is None and d["total_identities"] == 0


# ------------------------------------------------------------------------------------ identities
def test_identity_explorer_filters(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.VIEWER].email)
    priv = c.get("/api/v1/identities?privileged=true&page_size=200").json()
    assert priv["total"] > 0 and all(i["is_privileged"] for i in priv["items"])
    dis = c.get("/api/v1/identities?status=disabled&page_size=200").json()
    assert dis["total"] > 0 and all(i["enabled"] is False for i in dis["items"])
    facets = c.get("/api/v1/identities/facets").json()
    dept = facets["departments"][0]
    by_dept = c.get("/api/v1/identities", params={"department": dept["key"], "page_size": 200}).json()
    assert by_dept["total"] == dept["count"]
    ou = facets["organizational_units"][0]
    assert c.get("/api/v1/identities", params={"ou": ou["key"]}).json()["total"] == ou["count"]
    first = priv["items"][0]
    hit = c.get("/api/v1/identities", params={"q": first["sam_account_name"]}).json()
    assert any(i["id"] == first["id"] for i in hit["items"])
    # LIKE wildcards are escaped: "%" must not match everything
    assert c.get("/api/v1/identities?q=%25").json()["total"] == 0
    with_findings = c.get("/api/v1/identities?has_findings=true&page_size=5").json()
    assert all(i["open_findings"] > 0 for i in with_findings["items"])
    assert c.get("/api/v1/identities?page_size=100000").json()["page_size"] == 200


def test_identity_detail_has_groups_findings_and_provenance(
    app, db: Session, tenant_a: TenantFixture
) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.VIEWER].email)
    nested = db.scalar(
        select(Identity).where(
            Identity.tenant_id == tenant_a.tenant.id, Identity.privileged_groups.op("@>")([{"via": "nested"}])
        )
    )
    assert nested is not None
    d = c.get(f"/api/v1/identities/{nested.id}").json()
    assert any(g["via"] == "nested" and g["is_privileged"] for g in d["groups"])
    assert any(f["rule_id"] == "IO-AD-003" for f in d["findings"])
    assert d["attribute_status"]["description"] == "not_collected"
    assert d["attribute_status"]["last_logon"] in ("present", "never")
    assert c.get("/api/v1/identities/00000000-0000-0000-0000-000000000000").status_code == 404


def test_group_detail(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.VIEWER].email)
    groups = c.get("/api/v1/groups?privileged=true&page_size=200").json()["items"]
    da = next(g for g in groups if g["name"] == "Domain Admins")
    d = c.get(f"/api/v1/groups/{da['id']}").json()
    assert d["privilege_tier"] == "tier0" and d["members"]
    assert any(m["member_type"] == "group" for m in d["members"])


# ------------------------------------------------------------------------------------ findings
def test_findings_filters(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.VIEWER].email)
    r = c.get("/api/v1/findings?severity=critical&severity=high&page_size=200").json()
    assert r["total"] > 0 and {f["severity"] for f in r["items"]} <= {"critical", "high"}
    r = c.get("/api/v1/findings?category=privileged_access&page_size=200").json()
    assert {f["category"] for f in r["items"]} == {"privileged_access"}
    assert c.get("/api/v1/findings?severity=bogus").status_code == 422


def test_finding_investigation_workflow(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    analyst = ApiClient(app, tenant_a.users[Role.ANALYST].email)
    fid = analyst.get("/api/v1/findings?severity=medium&page_size=1").json()["items"][0]["id"]
    detail = analyst.get(f"/api/v1/findings/{fid}").json()
    assert detail["evidence"]["identity"]["sam_account_name"]
    assert detail["score_breakdown"]["formula"]
    assert detail["recommendation"] and detail["rule_name"]

    r = analyst.patch(f"/api/v1/findings/{fid}/status", json={"status": "under_investigation"})
    assert r.status_code == 200 and r.json()["status"] == "under_investigation"
    assert (
        analyst.patch(f"/api/v1/findings/{fid}/status", json={"status": "under_investigation"}).status_code
        == 409
    )
    # Accepted risk / resolved require a justification
    assert (
        analyst.patch(f"/api/v1/findings/{fid}/status", json={"status": "accepted_risk"}).status_code == 422
    )
    assert (
        analyst.patch(
            f"/api/v1/findings/{fid}/status", json={"status": "resolved", "reason": "short"}
        ).status_code
        == 422
    )
    r = analyst.patch(
        f"/api/v1/findings/{fid}/status",
        json={"status": "accepted_risk", "reason": "Break-glass account, owner: CISO, reviewed."},
    )
    assert r.status_code == 200
    r = analyst.post(
        f"/api/v1/findings/{fid}/notes", json={"body": "<script>alert(1)</script> stored as text"}
    )
    assert r.status_code == 201
    body = r.json()
    assert [h["to_status"] for h in body["history"]] == ["under_investigation", "accepted_risk"]
    assert body["history"][0]["changed_by_name"] == tenant_a.users[Role.ANALYST].full_name
    assert body["notes"][0]["body"].startswith("<script>")  # stored verbatim; the UI renders it as text
    actions = [e.action for e in db.scalars(select(AuditEvent).where(AuditEvent.target_id == fid))]
    assert actions.count("finding.status_changed") == 2 and "finding.note_added" in actions
    assert analyst.post(f"/api/v1/findings/{fid}/notes", json={"body": ""}).status_code == 422
    assert analyst.post(f"/api/v1/findings/{fid}/notes", json={"body": "x" * 5001}).status_code == 422


def test_accepted_risk_is_carried_over_to_next_assessment(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    admin = ApiClient(app, tenant_a.users[Role.ADMIN].email)
    f = admin.get("/api/v1/findings?rule_id=IO-AD-005&page_size=1").json()["items"][0]
    admin.patch(
        f"/api/v1/findings/{f['id']}/status",
        json={"status": "accepted_risk", "reason": "Executive without manager by design."},
    )
    from app.domain import AssessmentSource
    from app.schemas.collection import CollectionDocument
    from app.services.ingestion import ingest_collection

    raw, _ = generate(domain="alpha.example", seed=len("alpha"), now=FIXED_NOW, scale=0.6)
    new = ingest_collection(
        db,
        tenant_id=tenant_a.tenant.id,
        user_id=None,
        doc=CollectionDocument.model_validate(raw),
        source=AssessmentSource.DEMO,
        name="2nd",
    )
    db.commit()
    carried = db.scalars(
        select(Finding).where(Finding.assessment_id == new.id, Finding.status == FindingStatus.ACCEPTED_RISK)
    ).all()
    assert len(carried) == 1 and carried[0].object_label == f["object_label"]
    hist = db.scalar(select(FindingStatusHistory).where(FindingStatusHistory.finding_id == carried[0].id))
    assert "Carried over" in hist.reason and hist.changed_by is None


# ------------------------------------------------------------------------------------ reports
def test_reports_export_and_are_audited(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.VIEWER].email)
    ex = c.get("/api/v1/reports/executive").json()
    assert ex["methodology"] and ex["limitations"] and ex["key_messages"][0].startswith("SYNTHETIC")
    for url in ("/api/v1/reports/executive.pdf", "/api/v1/reports/technical.pdf"):
        r = c.get(url)
        assert r.status_code == 200 and r.content.startswith(b"%PDF") and len(r.content) > 2000
        assert "attachment;" in r.headers["content-disposition"] and r.headers["cache-control"] == "no-store"
    r = c.get("/api/v1/reports/findings.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(r.content.decode("utf-8-sig"))))
    n_findings = db.scalar(
        select(func.count()).select_from(Finding).where(Finding.tenant_id == tenant_a.tenant.id)
    )
    assert len(rows) - 1 == n_findings
    exports = db.scalars(select(AuditEvent).where(AuditEvent.action == "report.exported")).all()
    assert {e.details["format"] for e in exports} == {"executive_pdf", "technical_pdf", "findings_csv"}


def test_csv_formula_injection_is_neutralised() -> None:
    from app.services.reports import csv_safe

    assert csv_safe('=HYPERLINK("http://x")') == '\'=HYPERLINK("http://x")'
    assert csv_safe("+1") == "'+1" and csv_safe("-2") == "'-2" and csv_safe("@SUM(A1)") == "'@SUM(A1)"
    assert csv_safe("normal") == "normal" and csv_safe(None) == ""


def test_pdf_escapes_markup_from_directory_data(db: Session) -> None:
    from app.services.reports import _p, _styles

    para = _p("<font color=red>Evil</font> & <b>bold</b>", _styles()["body"])
    assert "&lt;font" in para.text


def test_reports_without_assessment_return_404(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "empty", with_data=False)
    assert ApiClient(app, t.users[Role.VIEWER].email).get("/api/v1/reports/findings.csv").status_code == 404


# ------------------------------------------------------------------------------------ ingestion
def test_demo_assessment_endpoint(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "fresh", with_data=False)
    c = ApiClient(app, t.users[Role.ADMIN].email)
    r = c.post("/api/v1/assessments/demo", json={"name": "Demo run"})
    assert r.status_code == 202 and r.json()["status"] == "processing"
    assert r.headers["location"] == f"/api/v1/assessments/{r.json()['id']}"
    body = wait_for_assessment(c, r.json()["id"])
    assert body["is_synthetic"] and body["source"] == "demo" and body["status"] == "completed"
    assert body["stats"]["findings"] > 0 and body["environment_id"] == "fresh.example"


def _import_doc() -> dict:  # type: ignore[type-arg]
    raw, _ = generate(domain="corp.example", seed=7, now=FIXED_NOW, scale=0.3)
    raw["synthetic"] = False
    raw["collector"] = {"name": "test-collector", "version": "0.0.1"}
    return raw


def test_import_endpoint_runs_pipeline(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "imp", with_data=False)
    c = ApiClient(app, t.users[Role.ADMIN].email)
    r = c.post("/api/v1/assessments/import", json=_import_doc())
    assert r.status_code == 202, r.text
    body = wait_for_assessment(c, r.json()["id"])
    assert body["status"] == "completed" and body["source"] == "import" and not body["is_synthetic"]
    audit = c.get("/api/v1/audit-events?action=assessment.import").json()["items"]
    assert audit[0]["outcome"] == "success" and audit[0]["actor_email"] == t.users[Role.ADMIN].email


def test_import_rejects_synthetic_flag(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "imp", with_data=False)
    doc = _import_doc()
    doc["synthetic"] = True
    r = ApiClient(app, t.users[Role.ADMIN].email).post("/api/v1/assessments/import", json=doc)
    assert r.status_code == 422


def test_import_validation_does_not_echo_input(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "imp", with_data=False)
    doc = _import_doc()
    doc["users"][0]["unicodePwd"] = "SuperSecretValue123"
    r = ApiClient(app, t.users[Role.ADMIN].email).post("/api/v1/assessments/import", json=doc)
    assert r.status_code == 422
    assert "SuperSecretValue123" not in r.text
    assert r.json()["error"]["code"] == "validation_error"


def test_import_body_size_limit(app, db: Session, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from app.main import BodySizeLimitMiddleware

    t = make_tenant(db, "imp", with_data=False)
    c = ApiClient(app, t.users[Role.ADMIN].email)
    for mw in app.user_middleware:
        if mw.cls is BodySizeLimitMiddleware:
            monkeypatch.setitem(mw.kwargs, "max_bytes", 1000)
    app.middleware_stack = app.build_middleware_stack()
    try:
        r = c.post("/api/v1/assessments/import", json=_import_doc())
        assert r.status_code == 413
    finally:
        monkeypatch.undo()
        app.middleware_stack = app.build_middleware_stack()
