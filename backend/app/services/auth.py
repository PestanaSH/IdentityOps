"""Login / logout / session lifecycle."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.models import Membership, Tenant, User, UserSession
from app.models.base import utcnow
from app.security.passwords import hash_password, needs_rehash, verify_password
from app.security.tokens import new_token, token_hash
from app.services import audit
from app.services.audit import RequestMeta


class LoginFailed(Exception):
    """Generic failure: callers must not reveal which check failed (the reason is for internal use)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class IssuedSession:
    session_token: str
    csrf_token: str
    session: UserSession
    user: User
    membership: Membership
    tenant: Tenant


def login(
    db: Session, email: str, password: str, tenant_slug: str | None, meta: RequestMeta
) -> IssuedSession:
    settings = get_settings()
    now = utcnow()
    email_n = email.strip().lower()
    user = db.scalar(select(User).where(User.email == email_n))

    def fail(reason: str) -> LoginFailed:
        # Record the failure under each tenant the account belongs to, so tenant admins can see attacks
        # against their users (tenant_id NULL only when the account does not exist).
        tenant_ids: list[uuid.UUID | None] = [None]
        if user is not None:
            tenant_ids = list(
                db.scalars(select(Membership.tenant_id).where(Membership.user_id == user.id).limit(10))
            ) or [None]
        for tid in tenant_ids:
            audit.record(
                db,
                action="auth.login",
                outcome="failure",
                tenant_id=tid,
                actor_email=email_n[:320],
                actor_user_id=user.id if user else None,
                meta=meta,
                details={"reason": reason},
            )
        db.commit()
        return LoginFailed(reason)

    # Always run the hash verification (dummy hash if unknown user) to equalise timing.
    password_ok = verify_password(user.password_hash if user else None, password)
    if user is None:
        raise fail("unknown_user")
    # Re-read the row under a lock AFTER the (slow) hash check, so that concurrent attempts are
    # serialised and cannot all observe failed_login_count=0 (lockout-bypass race).
    user = db.scalar(
        select(User).where(User.id == user.id).with_for_update().execution_options(populate_existing=True)
    )
    assert user is not None
    if user.locked_until and user.locked_until > now:
        raise fail("locked")
    if not password_ok:
        user.failed_login_count += 1
        if user.failed_login_count >= settings.login_max_failures:
            user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
            user.failed_login_count = 0
        raise fail("bad_password")
    if not user.is_active:
        raise fail("inactive")

    memberships = db.execute(
        select(Membership, Tenant)
        .join(Tenant, Tenant.id == Membership.tenant_id)
        .where(Membership.user_id == user.id)
    ).all()
    if tenant_slug:
        memberships = [m for m in memberships if m[1].slug == tenant_slug]
    if len(memberships) != 1:
        raise fail("tenant_selection" if memberships else "no_membership")
    membership, tenant = memberships[0]

    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    membership.last_login_at = now  # per-tenant value exposed to tenant admins

    s_token, c_token = new_token(), new_token()
    sess = UserSession(
        token_hash=token_hash(s_token),
        csrf_hash=token_hash(c_token),
        user_id=user.id,
        tenant_id=tenant.id,
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(hours=settings.session_ttl_hours),
        ip_address=meta.ip,
        user_agent=(meta.user_agent or "")[:300] or None,
    )
    db.add(sess)
    # Opportunistic cleanup of this user's expired sessions
    db.execute(delete(UserSession).where(UserSession.user_id == user.id, UserSession.expires_at < now))
    audit.record(
        db, action="auth.login", tenant_id=tenant.id, actor_user_id=user.id, actor_email=user.email, meta=meta
    )
    db.commit()
    return IssuedSession(s_token, c_token, sess, user, membership, tenant)


def logout(db: Session, session_hash: str) -> None:
    db.execute(delete(UserSession).where(UserSession.token_hash == session_hash))
