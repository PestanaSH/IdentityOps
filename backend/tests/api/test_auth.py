"""Authentication, sessions, CSRF and login throttling."""

from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.domain import Role
from app.models import AuditEvent, User, UserSession
from app.models.base import utcnow
from app.security.passwords import verify_password
from tests.conftest import PASSWORD, ApiClient, make_tenant


def test_login_sets_hardened_cookies_and_me_works(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "alpha", with_data=False)
    c = ApiClient(app)
    r = c.login(t.users[Role.ANALYST].email)
    assert r.status_code == 200
    assert r.json()["role"] == "analyst" and r.json()["tenant"]["slug"] == "alpha"
    set_cookie = r.headers.get_list("set-cookie")
    session_cookie = next(h for h in set_cookie if h.startswith("io_session="))
    assert "HttpOnly" in session_cookie and "SameSite=strict" in session_cookie
    csrf_cookie = next(h for h in set_cookie if h.startswith("io_csrf="))
    assert "HttpOnly" not in csrf_cookie
    assert c.get("/api/v1/auth/me").json()["email"] == t.users[Role.ANALYST].email
    # Only a hash of the token is stored
    raw = c.c.cookies.get("io_session")
    assert db.scalar(select(UserSession).where(UserSession.token_hash == raw)) is None


def test_password_is_hashed_with_argon2id(db: Session) -> None:
    t = make_tenant(db, "alpha", with_data=False)
    u = t.users[Role.ADMIN]
    assert u.password_hash.startswith("$argon2id$")
    assert verify_password(u.password_hash, PASSWORD) and not verify_password(u.password_hash, "nope")


def test_invalid_credentials_are_generic_and_audited(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "alpha", with_data=False)
    c = ApiClient(app)
    r1 = c.login(t.users[Role.ADMIN].email, "wrong-password-123")
    r2 = c.login("nobody@alpha.example", "wrong-password-123")
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["error"]["message"] == r2.json()["error"]["message"] == "Invalid credentials"
    events = db.scalars(
        select(AuditEvent).where(AuditEvent.action == "auth.login", AuditEvent.outcome == "failure")
    ).all()
    assert {e.details["reason"] for e in events} == {"bad_password", "unknown_user"}
    assert all("wrong-password" not in str(e.details) for e in events)


def test_account_lockout_after_repeated_failures(app, db: Session, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    from app.api.routers import auth as auth_router
    from app.config import get_settings

    monkeypatch.setattr(get_settings(), "login_max_failures", 5)
    t = make_tenant(db, "alpha", with_data=False)
    email = t.users[Role.VIEWER].email
    c = ApiClient(app)
    for _ in range(5):
        assert c.login(email, "bad-password-xyz").status_code == 401
    assert c.login(email, PASSWORD).status_code == 429  # this source is throttled for this account
    auth_router.reset_limiters()
    assert c.login(email, PASSWORD).status_code == 401  # account-level lock (backstop) still applies
    db.expire_all()
    assert db.scalar(select(User).where(User.email == email)).locked_until is not None


def test_failures_from_one_source_do_not_lock_out_other_sources(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    from app.api.routers import auth as auth_router

    t = make_tenant(db, "alpha", with_data=False)
    email = t.users[Role.VIEWER].email
    attacker = ApiClient(app)
    for _ in range(6):
        attacker.login(email, "bad-password-xyz")
    # Simulate the legitimate user arriving from another address: only the (account, IP) pair is throttled
    auth_router._pair_failures.reset()  # equivalent to a different source IP for the per-pair limiter
    assert ApiClient(app).login(email, PASSWORD).status_code == 200


def test_failed_login_is_visible_to_tenant_admin(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "alpha", with_data=False)
    ApiClient(app).login(t.users[Role.VIEWER].email, "bad-password-xyz")
    admin = ApiClient(app, t.users[Role.ADMIN].email)
    events = admin.get("/api/v1/audit-events?action=auth.login").json()["items"]
    assert any(e["outcome"] == "failure" and e["actor_email"] == t.users[Role.VIEWER].email for e in events)


def test_ip_rate_limit(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    make_tenant(db, "alpha", with_data=False)
    c = ApiClient(app)
    codes = [c.login(f"x{i}@alpha.example", "irrelevant-pass").status_code for i in range(25)]
    assert 429 in codes


def test_inactive_user_cannot_login(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "alpha", with_data=False)
    u = t.users[Role.VIEWER]
    u.is_active = False
    db.commit()
    assert ApiClient(app).login(u.email).status_code == 401


def test_logout_revokes_session(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "alpha", with_data=False)
    c = ApiClient(app, t.users[Role.VIEWER].email)
    stolen = c.c.cookies.get("io_session")
    assert c.post("/api/v1/auth/logout").status_code == 204
    replay = ApiClient(app)
    replay.c.cookies.set("io_session", stolen)
    assert replay.get("/api/v1/auth/me").status_code == 401


def test_expired_and_idle_sessions_rejected(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "alpha", with_data=False)
    c = ApiClient(app, t.users[Role.VIEWER].email)
    sess = db.scalar(select(UserSession))
    sess.last_seen_at = utcnow() - timedelta(hours=3)  # idle timeout is 60 minutes
    db.commit()
    assert c.get("/api/v1/auth/me").status_code == 401
    assert db.scalar(select(UserSession)) is None


def test_csrf_required_for_state_changes(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    t = make_tenant(db, "alpha", with_data=False)
    c = ApiClient(app, t.users[Role.VIEWER].email)
    assert c.c.post("/api/v1/auth/logout").status_code == 403
    assert c.c.post("/api/v1/auth/logout", headers={"X-CSRF-Token": "forged"}).status_code == 403
    other = ApiClient(app, t.users[Role.ANALYST].email)  # another user's valid token is not accepted
    assert c.c.post("/api/v1/auth/logout", headers={"X-CSRF-Token": other.csrf}).status_code == 403
    assert c.post("/api/v1/auth/logout").status_code == 204


def test_multi_tenant_user_must_choose_tenant(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    from app.models import Membership

    a = make_tenant(db, "alpha", with_data=False)
    b = make_tenant(db, "bravo", with_data=False)
    u = a.users[Role.ANALYST]
    db.add(Membership(user_id=u.id, tenant_id=b.tenant.id, role=Role.VIEWER))
    db.commit()
    c = ApiClient(app)
    assert c.login(u.email).status_code == 401
    r = c.login(u.email, tenant_slug="bravo")
    assert r.status_code == 200 and r.json()["role"] == "viewer" and r.json()["tenant"]["slug"] == "bravo"


def test_security_headers_present(app, db: Session) -> None:  # type: ignore[no-untyped-def]
    r = ApiClient(app).get("/api/v1/health/live")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert "x-request-id" in r.headers
