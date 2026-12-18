"""Cross-tenant isolation (IDOR) tests. Tenant B's users must never read or modify tenant A's data."""

from __future__ import annotations

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain import Role
from app.models import Assessment, Finding, Group, Identity
from tests.conftest import ApiClient, TenantFixture


@pytest.fixture
def two(tenant_a: TenantFixture, tenant_b: TenantFixture) -> tuple[TenantFixture, TenantFixture]:
    return tenant_a, tenant_b


def _ids(db: Session, t: TenantFixture) -> dict[str, str]:
    tid = t.tenant.id
    return {
        "assessment": str(db.scalar(select(Assessment.id).where(Assessment.tenant_id == tid))),
        "identity": str(db.scalar(select(Identity.id).where(Identity.tenant_id == tid))),
        "group": str(db.scalar(select(Group.id).where(Group.tenant_id == tid))),
        "finding": str(db.scalar(select(Finding.id).where(Finding.tenant_id == tid))),
    }


def test_cross_tenant_reads_return_404(app, db: Session, two) -> None:  # type: ignore[no-untyped-def]
    a, b = two
    a_ids = _ids(db, a)
    attacker = ApiClient(app, b.users[Role.ADMIN].email)
    urls = [
        f"/api/v1/assessments/{a_ids['assessment']}",
        f"/api/v1/identities/{a_ids['identity']}",
        f"/api/v1/groups/{a_ids['group']}",
        f"/api/v1/findings/{a_ids['finding']}",
        f"/api/v1/dashboard/summary?assessment_id={a_ids['assessment']}",
        f"/api/v1/identities?assessment_id={a_ids['assessment']}",
        f"/api/v1/findings?assessment_id={a_ids['assessment']}",
        f"/api/v1/groups?assessment_id={a_ids['assessment']}",
        f"/api/v1/computers?assessment_id={a_ids['assessment']}",
        f"/api/v1/reports/executive?assessment_id={a_ids['assessment']}",
        f"/api/v1/reports/findings.csv?assessment_id={a_ids['assessment']}",
        f"/api/v1/reports/executive.pdf?assessment_id={a_ids['assessment']}",
        f"/api/v1/reports/technical.pdf?assessment_id={a_ids['assessment']}",
    ]
    for url in urls:
        r = attacker.get(url)
        assert r.status_code == 404, f"{url} -> {r.status_code}"
        assert a.tenant.slug not in r.text


def test_cross_tenant_writes_return_404_and_change_nothing(app, db: Session, two) -> None:  # type: ignore[no-untyped-def]
    a, b = two
    fid = _ids(db, a)["finding"]
    attacker = ApiClient(app, b.users[Role.ADMIN].email)
    r1 = attacker.patch(f"/api/v1/findings/{fid}/status", json={"status": "resolved", "reason": "x" * 20})
    r2 = attacker.post(f"/api/v1/findings/{fid}/notes", json={"body": "pwned"})
    assert r1.status_code == r2.status_code == 404
    db.expire_all()
    f = db.get(Finding, fid)
    assert f is not None and f.status.value == "open"


def test_identity_filter_cannot_pivot_across_tenants(app, db: Session, two) -> None:  # type: ignore[no-untyped-def]
    a, b = two
    a_identity = _ids(db, a)["identity"]
    attacker = ApiClient(app, b.users[Role.VIEWER].email)
    r = attacker.get(f"/api/v1/findings?identity_id={a_identity}")
    assert r.status_code == 200 and r.json()["total"] == 0


def test_lists_only_contain_own_tenant_data(app, db: Session, two) -> None:  # type: ignore[no-untyped-def]
    _, b = two
    client_b = ApiClient(app, b.users[Role.VIEWER].email)
    b_identity_ids = {
        str(i) for i in db.scalars(select(Identity.id).where(Identity.tenant_id == b.tenant.id))
    }
    items = client_b.get("/api/v1/identities?page_size=200").json()["items"]
    assert items and {i["id"] for i in items} <= b_identity_ids
    summary = client_b.get("/api/v1/dashboard/summary").json()
    assert summary["assessment"]["environment_id"] == "bravo.example"
    audit = ApiClient(app, b.users[Role.ADMIN].email).get("/api/v1/audit-events?page_size=200").json()
    assert all(e["actor_email"] is None or "alpha" not in e["actor_email"] for e in audit["items"])


def test_client_supplied_tenant_id_is_ignored(app, db: Session, two) -> None:  # type: ignore[no-untyped-def]
    a, b = two
    client_b = ApiClient(app, b.users[Role.VIEWER].email)
    r = client_b.get(f"/api/v1/identities?tenant_id={a.tenant.id}", headers={"X-Tenant-ID": str(a.tenant.id)})
    assert r.status_code == 200
    a_ids = {str(i) for i in db.scalars(select(Identity.id).where(Identity.tenant_id == a.tenant.id))}
    assert not ({i["id"] for i in r.json()["items"]} & a_ids)


def test_member_management_is_tenant_scoped(app, db: Session, two) -> None:  # type: ignore[no-untyped-def]
    from app.models import Membership

    a, b = two
    a_membership = db.scalar(select(Membership.id).where(Membership.tenant_id == a.tenant.id))
    attacker = ApiClient(app, b.users[Role.ADMIN].email)
    assert attacker.patch(f"/api/v1/members/{a_membership}", json={"role": "viewer"}).status_code == 404
    emails = {m["email"] for m in attacker.get("/api/v1/members").json()}
    assert all(e.endswith("@bravo.example") for e in emails)
