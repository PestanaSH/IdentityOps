"""Role-based authorization matrix and unauthenticated access."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain import Role
from app.models import AuditEvent, Finding
from tests.conftest import ApiClient, TenantFixture

READ_ENDPOINTS = [
    "/api/v1/auth/me",
    "/api/v1/dashboard/summary",
    "/api/v1/assessments",
    "/api/v1/identities",
    "/api/v1/identities/facets",
    "/api/v1/groups",
    "/api/v1/computers",
    "/api/v1/findings",
    "/api/v1/rules",
    "/api/v1/reports/executive",
]


@pytest.mark.parametrize("url", [*READ_ENDPOINTS, "/api/v1/members", "/api/v1/audit-events"])
def test_unauthenticated_requests_rejected(app, url: str) -> None:  # type: ignore[no-untyped-def]
    r = ApiClient(app).get(url)
    assert r.status_code == 401
    assert r.json()["error"]["code"] == "unauthenticated"


def test_forged_session_cookie_rejected(app) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app)
    c.c.cookies.set("io_session", "A" * 43)
    assert c.get("/api/v1/auth/me").status_code == 401
    c.c.cookies.set("io_session", "A" * 5000)
    assert c.get("/api/v1/auth/me").status_code == 401


@pytest.mark.parametrize("role", list(Role))
def test_all_roles_can_read(app, tenant_a: TenantFixture, role: Role) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[role].email)
    for url in READ_ENDPOINTS:
        assert c.get(url).status_code == 200, url


def _finding_id(db: Session, t: TenantFixture) -> str:
    return str(db.scalar(select(Finding.id).where(Finding.tenant_id == t.tenant.id)))


@pytest.mark.parametrize("role,expected", [(Role.VIEWER, 403), (Role.ANALYST, 200), (Role.ADMIN, 200)])
def test_status_change_requires_analyst(
    app,
    db: Session,
    tenant_a: TenantFixture,
    role: Role,  # type: ignore[no-untyped-def]
    expected: int,
) -> None:
    c = ApiClient(app, tenant_a.users[role].email)
    r = c.patch(
        f"/api/v1/findings/{_finding_id(db, tenant_a)}/status", json={"status": "under_investigation"}
    )
    assert r.status_code == expected


@pytest.mark.parametrize("role,expected", [(Role.VIEWER, 403), (Role.ANALYST, 201)])
def test_notes_require_analyst(app, db: Session, tenant_a: TenantFixture, role: Role, expected: int) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[role].email)
    assert (
        c.post(f"/api/v1/findings/{_finding_id(db, tenant_a)}/notes", json={"body": "hi"}).status_code
        == expected
    )


@pytest.mark.parametrize("role", [Role.VIEWER, Role.ANALYST])
def test_admin_only_endpoints(app, db: Session, tenant_a: TenantFixture, role: Role) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[role].email)
    assert c.get("/api/v1/members").status_code == 403
    assert c.get("/api/v1/audit-events").status_code == 403
    assert c.post("/api/v1/assessments/demo", json={}).status_code == 403
    assert (
        c.post(
            "/api/v1/members",
            json={
                "email": "n@alpha.example",
                "full_name": "N",
                "role": "admin",
                "initial_password": "Long-enough-pass-1",
            },
        ).status_code
        == 403
    )
    denied = db.scalars(select(AuditEvent).where(AuditEvent.action == "authz.denied")).all()
    assert len(denied) >= 4


def test_admin_cannot_lock_themselves_out(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    c = ApiClient(app, tenant_a.users[Role.ADMIN].email)
    me = next(m for m in c.get("/api/v1/members").json() if m["role"] == "admin")
    assert c.patch(f"/api/v1/members/{me['membership_id']}", json={"role": "viewer"}).status_code == 409
    assert c.patch(f"/api/v1/members/{me['membership_id']}", json={"is_active": False}).status_code == 409


def test_member_lifecycle(app, db: Session, tenant_a: TenantFixture) -> None:  # type: ignore[no-untyped-def]
    admin = ApiClient(app, tenant_a.users[Role.ADMIN].email)
    weak = admin.post(
        "/api/v1/members",
        json={
            "email": "new@alpha.example",
            "full_name": "New",
            "role": "analyst",
            "initial_password": "short",
        },
    )
    assert weak.status_code == 422
    r = admin.post(
        "/api/v1/members",
        json={
            "email": "new@alpha.example",
            "full_name": "New",
            "role": "analyst",
            "initial_password": "A-long-enough-passphrase",
        },
    )
    assert r.status_code == 201
    new = ApiClient(app, "new@alpha.example", "A-long-enough-passphrase")
    assert new.get("/api/v1/auth/me").json()["role"] == "analyst"
    # Role change revokes the user's sessions; deactivation blocks login
    assert (
        admin.patch(f"/api/v1/members/{r.json()['membership_id']}", json={"role": "viewer"}).status_code
        == 200
    )
    assert new.get("/api/v1/auth/me").status_code == 401
    assert (
        admin.patch(f"/api/v1/members/{r.json()['membership_id']}", json={"is_active": False}).status_code
        == 200
    )
    assert ApiClient(app).login("new@alpha.example", "A-long-enough-passphrase").status_code == 401
    dup = admin.post(
        "/api/v1/members",
        json={
            "email": "NEW@alpha.example",
            "full_name": "Dup",
            "role": "viewer",
            "initial_password": "A-long-enough-passphrase",
        },
    )
    assert dup.status_code == 409
