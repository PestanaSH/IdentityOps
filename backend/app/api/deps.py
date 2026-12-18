"""Request-scoped dependencies: authentication, tenant context, role checks, CSRF."""

from __future__ import annotations

import ipaddress
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.db import get_db, get_sessionmaker
from app.domain import ROLE_RANK, Role
from app.models import Membership, Tenant, User, UserSession
from app.models.base import utcnow
from app.security.tokens import constant_time_equals, token_hash
from app.services import audit
from app.services.audit import RequestMeta

SESSION_COOKIE = "io_session"
CSRF_COOKIE = "io_csrf"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@lru_cache(maxsize=1024)
def _is_trusted_proxy(ip: str, cidrs: tuple[str, ...]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in ipaddress.ip_network(c, strict=False) for c in cidrs)


def request_meta(request: Request) -> RequestMeta:
    ip = request.client.host if request.client else None
    if ip and _is_trusted_proxy(ip, tuple(get_settings().trusted_proxies)):
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            # The trusted proxy APPENDS the peer address, so only the right-most entry is trustworthy;
            # left-most entries are client-controlled.
            ip = fwd.split(",")[-1].strip()[:64]
    return RequestMeta(
        ip=ip,
        user_agent=request.headers.get("user-agent"),
        request_id=getattr(request.state, "request_id", None),
    )


@dataclass(frozen=True, slots=True)
class TenantContext:
    """Who is calling and on behalf of which tenant. The ONLY source of tenant_id for data access."""

    user_id: uuid.UUID
    email: str
    full_name: str
    tenant_id: uuid.UUID
    tenant_name: str
    tenant_slug: str
    role: Role
    session_hash: str
    session_expires_at: datetime
    meta: RequestMeta

    def has_role(self, minimum: Role) -> bool:
        return ROLE_RANK[self.role] >= ROLE_RANK[minimum]


def _unauthorized() -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail="Authentication required")


def get_tenant_context(request: Request, db: Session = Depends(get_db)) -> TenantContext:
    token = request.cookies.get(SESSION_COOKIE)
    if not token or len(token) > 128:
        raise _unauthorized()
    th = token_hash(token)
    sess = db.get(UserSession, th)
    now = utcnow()
    settings = get_settings()
    if sess is None:
        raise _unauthorized()
    idle_limit = sess.last_seen_at + timedelta(minutes=settings.session_idle_minutes)
    if sess.expires_at <= now or idle_limit <= now:
        db.delete(sess)
        db.commit()
        raise _unauthorized()

    row = db.execute(
        select(User, Membership, Tenant)
        .join(Membership, Membership.user_id == User.id)
        .join(Tenant, Tenant.id == Membership.tenant_id)
        .where(User.id == sess.user_id, Membership.tenant_id == sess.tenant_id)
    ).first()
    if row is None or not row[0].is_active:
        db.delete(sess)
        db.commit()
        raise _unauthorized()
    user, membership, tenant = row

    # CSRF: double-submit cookie, bound to the session
    if request.method not in SAFE_METHODS:
        header = request.headers.get(CSRF_HEADER, "")
        if not header or len(header) > 128 or not constant_time_equals(token_hash(header), sess.csrf_hash):
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="CSRF token missing or invalid")

    if (now - sess.last_seen_at).total_seconds() > 60:  # throttle writes
        sess.last_seen_at = now
        db.commit()

    return TenantContext(
        user_id=user.id,
        email=user.email,
        full_name=user.full_name,
        tenant_id=tenant.id,
        tenant_name=tenant.name,
        tenant_slug=tenant.slug,
        role=membership.role,
        session_hash=th,
        session_expires_at=sess.expires_at,
        meta=request_meta(request),
    )


def require_role(minimum: Role) -> Callable[[TenantContext], TenantContext]:
    def checker(ctx: TenantContext = Depends(get_tenant_context)) -> TenantContext:
        if not ctx.has_role(minimum):
            # Audit in an independent transaction so the denial is recorded even if the request fails.
            with get_sessionmaker()() as adb:
                audit.record(
                    adb,
                    action="authz.denied",
                    outcome="denied",
                    tenant_id=ctx.tenant_id,
                    actor_user_id=ctx.user_id,
                    actor_email=ctx.email,
                    meta=ctx.meta,
                    details={"required_role": minimum.value, "role": ctx.role.value},
                )
                adb.commit()
            raise HTTPException(status.HTTP_403_FORBIDDEN, detail="Insufficient role for this action")
        return ctx

    return checker


Viewer = Depends(require_role(Role.VIEWER))
Analyst = Depends(require_role(Role.ANALYST))
Admin = Depends(require_role(Role.ADMIN))
