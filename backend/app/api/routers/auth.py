from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import (
    CSRF_COOKIE,
    SESSION_COOKIE,
    TenantContext,
    get_tenant_context,
    request_meta,
)
from app.config import get_settings
from app.db import get_db
from app.schemas.api import LoginRequest, MeResponse, TenantOut
from app.security.throttle import SlidingWindowLimiter
from app.services import audit
from app.services import auth as auth_service

router = APIRouter(prefix="/auth", tags=["auth"])

_ip_limiter: SlidingWindowLimiter | None = None
# Failed attempts per (account, source IP): an attacker elsewhere cannot lock the real user out this way.
# The DB-level account lockout (LOGIN_MAX_FAILURES, default 20) remains as a backstop against distributed
# guessing.
_pair_failures = SlidingWindowLimiter(5, 15 * 60)


def ip_limiter() -> SlidingWindowLimiter:
    global _ip_limiter
    if _ip_limiter is None:
        _ip_limiter = SlidingWindowLimiter(get_settings().login_ip_max_attempts_per_minute, 60)
    return _ip_limiter


def reset_limiters() -> None:
    ip_limiter().reset()
    _pair_failures.reset()


def _set_cookies(response: Response, session_token: str, csrf_token: str, max_age: int) -> None:
    secure = get_settings().cookie_secure
    response.set_cookie(
        SESSION_COOKIE,
        session_token,
        max_age=max_age,
        httponly=True,
        secure=secure,
        samesite="strict",
        path="/",
    )
    # Readable by the SPA so it can echo it in X-CSRF-Token (double-submit pattern)
    response.set_cookie(
        CSRF_COOKIE, csrf_token, max_age=max_age, httponly=False, secure=secure, samesite="strict", path="/"
    )


@router.post("/login", response_model=MeResponse)
def login(
    body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)
) -> MeResponse:
    meta = request_meta(request)
    pair = f"{body.email.lower()}|{meta.ip or 'unknown'}"
    if not ip_limiter().hit(meta.ip or "unknown") or _pair_failures.blocked(pair):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts, retry later",
            headers={"Retry-After": "60"},
        )
    try:
        issued = auth_service.login(db, body.email, body.password, body.tenant_slug, meta)
    except auth_service.LoginFailed as exc:
        if exc.reason in ("bad_password", "locked"):
            _pair_failures.hit(pair)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials") from None
    max_age = get_settings().session_ttl_hours * 3600
    _set_cookies(response, issued.session_token, issued.csrf_token, max_age)
    response.headers["Cache-Control"] = "no-store"
    return MeResponse(
        user_id=issued.user.id,
        email=issued.user.email,
        full_name=issued.user.full_name,
        role=issued.membership.role,
        tenant=TenantOut.model_validate(issued.tenant),
        session_expires_at=issued.session.expires_at,
    )


@router.post("/logout", status_code=204)
def logout(
    response: Response, ctx: TenantContext = Depends(get_tenant_context), db: Session = Depends(get_db)
) -> Response:
    auth_service.logout(db, ctx.session_hash)
    audit.record(
        db,
        action="auth.logout",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        meta=ctx.meta,
    )
    db.commit()
    response = Response(status_code=204)
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")
    return response


@router.get("/me", response_model=MeResponse)
def me(ctx: TenantContext = Depends(get_tenant_context)) -> MeResponse:
    return MeResponse(
        user_id=ctx.user_id,
        email=ctx.email,
        full_name=ctx.full_name,
        role=ctx.role,
        tenant=TenantOut(id=ctx.tenant_id, name=ctx.tenant_name, slug=ctx.tenant_slug),
        session_expires_at=ctx.session_expires_at,
    )
