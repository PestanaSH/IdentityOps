"""Regression tests for issues found in the AppSec review."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import request_meta
from app.config import Settings, get_settings
from app.domain import Role
from app.models import User
from tests.conftest import PASSWORD, ApiClient, TenantFixture, make_tenant, wait_for_assessment


def test_concurrent_wrong_passwords_still_lock_the_account(app, db: Session, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setattr(get_settings(), "login_max_failures", 5)
    t = make_tenant(db, "alpha", with_data=False)
    email = t.users[Role.VIEWER].email

    def attempt(i: int) -> int:
        return ApiClient(app).login(email, f"wrong-password-{i}").status_code

    with ThreadPoolExecutor(max_workers=8) as pool:
        codes = list(pool.map(attempt, range(8)))
    assert set(codes) <= {401, 429}
    db.expire_all()
    assert db.scalar(select(User).where(User.email == email)).locked_until is not None
    assert ApiClient(app).login(email, PASSWORD).status_code in (401, 429)


def test_forwarded_for_uses_rightmost_entry(monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from starlette.requests import Request

    scope = {
        "type": "http",
        "headers": [(b"x-forwarded-for", b"6.6.6.6, 10.0.0.7")],
        "client": ("172.18.0.3", 1),
    }
    monkeypatch.setattr(get_settings(), "trusted_proxies", ["172.18.0.0/16"])
    assert request_meta(Request(scope)).ip == "10.0.0.7"  # right-most entry, appended by the trusted proxy
    monkeypatch.setattr(get_settings(), "trusted_proxies", ["10.9.0.0/16"])
    assert request_meta(Request(scope)).ip == "172.18.0.3"  # peer is not a trusted proxy: XFF ignored
    monkeypatch.setattr(get_settings(), "trusted_proxies", [])
    assert request_meta(Request(scope)).ip == "172.18.0.3"


def test_spoofed_forwarded_for_does_not_bypass_throttling(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    make_tenant(db, "alpha", with_data=False)
    c = ApiClient(app)
    codes = [
        c.c.post(
            "/api/v1/auth/login",
            json={"email": "viewer@alpha.example", "password": "x"},
            headers={"X-Forwarded-For": f"1.2.3.{i}"},
        ).status_code
        for i in range(12)
    ]
    assert 429 in codes


def test_small_body_limit_on_non_import_routes(app) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app)
    r = c.c.post(
        "/api/v1/auth/login",
        content=b"{" + b" " * 70_000 + b"}",
        headers={"content-type": "application/json"},
    )
    assert r.status_code == 413


def test_chunked_body_over_limit_is_rejected(app) -> None:  # type: ignore[no-untyped-def]
    def chunks():  # type: ignore[no-untyped-def]
        for _ in range(100):
            yield b" " * 1000

    r = ApiClient(app).c.post(
        "/api/v1/auth/login", content=chunks(), headers={"content-type": "application/json"}
    )
    assert r.status_code == 413


def test_analyst_cannot_accept_critical_risk_but_admin_can(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    analyst = ApiClient(app, tenant_a.users[Role.ANALYST].email)
    fid = analyst.get("/api/v1/findings?severity=critical&page_size=1").json()["items"][0]["id"]
    body = {"status": "accepted_risk", "reason": "Break-glass account approved by CISO."}
    assert analyst.patch(f"/api/v1/findings/{fid}/status", json=body).status_code == 403
    admin = ApiClient(app, tenant_a.users[Role.ADMIN].email)
    assert admin.patch(f"/api/v1/findings/{fid}/status", json=body).status_code == 200


def test_page_parameter_is_bounded(app, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.VIEWER].email)
    assert c.get("/api/v1/findings?page=99999999999999999999").status_code == 422
    assert c.get("/api/v1/identities?page=0").status_code == 422


def test_export_rate_limit(app, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.VIEWER].email)
    responses = [c.get("/api/v1/reports/findings.csv") for _ in range(12)]
    assert responses[0].status_code == 200
    limited = [r for r in responses if r.status_code == 429]
    assert limited and limited[0].headers["retry-after"] == "60"


@pytest.mark.parametrize(
    "env",
    [
        {"environment": "production", "cookie_secure": False, "demo_mode_enabled": False},
        {"environment": "production", "cookie_secure": True, "demo_mode_enabled": True},
        {"cors_origins": "*"},
    ],
)
def test_unsafe_settings_refused(env) -> None:  # type: ignore[no-untyped-def]
    with pytest.raises(ValidationError):
        Settings(database_url="postgresql+psycopg://x@y/z", **env)


def test_accepted_risk_not_carried_over_when_material_facts_change(db: Session) -> None:
    from app.demo.generator import generate
    from app.domain import AssessmentSource, FindingStatus
    from app.models import Finding, FindingStatusHistory
    from app.schemas.collection import CollectionDocument
    from app.services.ingestion import ingest_collection
    from tests.conftest import FIXED_NOW

    t = make_tenant(db, "alpha")
    f = db.scalar(select(Finding).where(Finding.tenant_id == t.tenant.id, Finding.rule_id == "IO-AD-005"))
    f.status = FindingStatus.ACCEPTED_RISK
    f.accepted_until = datetime.now(UTC) + timedelta(days=30)
    f.material_digest = "0" * 64  # facts at acceptance time differ from what is detected now
    db.add(
        FindingStatusHistory(
            tenant_id=t.tenant.id,
            finding_id=f.id,
            to_status=FindingStatus.ACCEPTED_RISK,
            reason="accepted earlier",
        )
    )
    db.commit()
    raw, _ = generate(domain="alpha.example", seed=len("alpha"), now=FIXED_NOW, scale=0.6)
    new = ingest_collection(
        db,
        tenant_id=t.tenant.id,
        user_id=None,
        doc=CollectionDocument.model_validate(raw),
        source=AssessmentSource.DEMO,
        name="2nd",
    )
    db.commit()
    carried = db.scalars(
        select(Finding).where(Finding.assessment_id == new.id, Finding.status == FindingStatus.ACCEPTED_RISK)
    ).all()
    assert carried == []


def test_analyst_cannot_resolve_high_severity(app, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    analyst = ApiClient(app, tenant_a.users[Role.ANALYST].email)
    fid = analyst.get("/api/v1/findings?severity=high&page_size=1").json()["items"][0]["id"]
    r = analyst.patch(
        f"/api/v1/findings/{fid}/status", json={"status": "resolved", "reason": "fixed it, honest"}
    )
    assert r.status_code == 403


def test_unauthenticated_import_rejected_before_body_is_read(app) -> None:  # type: ignore[no-untyped-def]
    r = ApiClient(app).c.post(
        "/api/v1/assessments/import",
        content=b"{not json" * 1000,
        headers={"content-type": "application/json"},
    )
    assert r.status_code == 401
    c = ApiClient(app)
    c.c.cookies.set("io_session", "forged-token")
    r = c.c.post(
        "/api/v1/assessments/import", content=b"{not json", headers={"content-type": "application/json"}
    )
    assert r.status_code == 401  # auth runs before JSON parsing (would be 422 otherwise)


def test_import_with_excessive_nesting_is_rejected(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "imp", with_data=False)
    groups = []
    for i in range(40):
        members = ["CN=U,DC=corp,DC=example"] if i == 0 else [f"CN=G{i - 1},DC=corp,DC=example"]
        groups.append(
            {
                "object_guid": f"00000000-0000-4000-8000-{i:012d}",
                "distinguished_name": f"CN=G{i},DC=corp,DC=example",
                "sam_account_name": f"G{i}",
                "name": f"G{i}",
                "members": members,
            }
        )
    doc = {
        "contract_version": "1.0",
        "collector": {"name": "t", "version": "1"},
        "collected_at": "2026-11-30T10:00:00Z",
        "environment": {"domain_dns_name": "corp.example"},
        "scope": {"base_dns": ["DC=corp,DC=example"]},
        "collected_attributes": {"user": ["enabled"]},
        "users": [
            {
                "object_guid": "11111111-1111-4111-8111-111111111111",
                "distinguished_name": "CN=U,DC=corp,DC=example",
                "sam_account_name": "u",
                "enabled": True,
            }
        ],
        "groups": groups,
    }
    c = ApiClient(app, t.users[Role.ADMIN].email)
    r = c.post("/api/v1/assessments/import", json=doc)
    assert r.status_code == 202
    body = wait_for_assessment(c, r.json()["id"])
    assert body["status"] == "failed" and "nesting" in body["error_message"]
    assert c.get(f"/api/v1/findings?assessment_id={body['id']}").status_code == 409  # not completed
    ev = c.get("/api/v1/audit-events?action=assessment.import").json()["items"][0]
    assert ev["outcome"] == "failure" and "nesting" in ev["details"]["error"]


def test_session_cookie_is_samesite_strict(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "alpha", with_data=False)
    r = ApiClient(app).login(t.users[Role.VIEWER].email)
    cookie = next(h for h in r.headers.get_list("set-cookie") if h.startswith("io_session="))
    assert "SameSite=strict" in cookie


def test_member_last_login_is_per_tenant(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    from app.models import Membership

    a = make_tenant(db, "alpha", with_data=False)
    b = make_tenant(db, "bravo", with_data=False)
    shared = a.users[Role.ANALYST]
    db.add(Membership(user_id=shared.id, tenant_id=b.tenant.id, role=Role.VIEWER))
    db.commit()
    ApiClient(app).login(shared.email, tenant_slug="alpha")
    members_b = ApiClient(app, b.users[Role.ADMIN].email).get("/api/v1/members").json()
    assert next(m for m in members_b if m["email"] == shared.email)["last_login_at"] is None
