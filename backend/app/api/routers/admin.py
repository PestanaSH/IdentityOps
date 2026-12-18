"""Rule catalogue (read), audit log and tenant member management (admin)."""

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import Admin, TenantContext, Viewer
from app.db import get_db
from app.domain import Role
from app.models import AuditEvent, DetectionRule, Membership, User, UserSession
from app.schemas.api import (
    AuditEventOut,
    MemberCreateRequest,
    MemberOut,
    MemberUpdateRequest,
    Page,
    RuleOut,
)
from app.security.passwords import hash_password, password_policy_error
from app.services import audit
from app.services.rules_sync import sync_rules

router = APIRouter(tags=["administration"])


@router.get("/rules", response_model=list[RuleOut])
def list_rules(ctx: TenantContext = Viewer, db: Session = Depends(get_db)) -> list[RuleOut]:
    rows = list(db.scalars(select(DetectionRule).order_by(DetectionRule.rule_id)))
    if not rows:
        sync_rules(db)
        db.commit()
        rows = list(db.scalars(select(DetectionRule).order_by(DetectionRule.rule_id)))
    return [RuleOut.model_validate(r) for r in rows]


@router.get("/audit-events", response_model=Page[AuditEventOut])
def list_audit_events(
    action: str | None = Query(default=None, max_length=64),
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = 50,
    ctx: TenantContext = Admin,
    db: Session = Depends(get_db),
) -> Page[AuditEventOut]:
    page, page_size = max(1, page), min(max(1, page_size), 200)
    stmt = select(AuditEvent).where(AuditEvent.tenant_id == ctx.tenant_id)
    if action:
        stmt = stmt.where(AuditEvent.action == action)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(AuditEvent.created_at.desc()).offset((page - 1) * page_size).limit(page_size)
    )
    return Page(
        items=[AuditEventOut.model_validate(e) for e in rows], total=total, page=page, page_size=page_size
    )


def _member_out(m: Membership, u: User) -> MemberOut:
    return MemberOut(
        membership_id=m.id,
        user_id=u.id,
        email=u.email,
        full_name=u.full_name,
        role=m.role,
        is_active=u.is_active,
        last_login_at=m.last_login_at,
        created_at=m.created_at,
    )


@router.get("/members", response_model=list[MemberOut])
def list_members(ctx: TenantContext = Admin, db: Session = Depends(get_db)) -> list[MemberOut]:
    rows = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.tenant_id == ctx.tenant_id)
        .order_by(User.email)
    ).all()
    return [_member_out(m, u) for m, u in rows]


@router.post("/members", response_model=MemberOut, status_code=201)
def create_member(
    body: MemberCreateRequest, ctx: TenantContext = Admin, db: Session = Depends(get_db)
) -> MemberOut:
    if err := password_policy_error(body.initial_password):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail=err)
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)) is not None:
        # MVP: one user record per email; adding existing users to another tenant is an operator task.
        raise HTTPException(status.HTTP_409_CONFLICT, detail="A user with this email already exists")
    user = User(email=email, full_name=body.full_name, password_hash=hash_password(body.initial_password))
    db.add(user)
    db.flush()
    m = Membership(user_id=user.id, tenant_id=ctx.tenant_id, role=body.role)
    db.add(m)
    db.flush()
    audit.record(
        db,
        action="member.created",
        tenant_id=ctx.tenant_id,
        actor_user_id=ctx.user_id,
        actor_email=ctx.email,
        target_type="user",
        target_id=user.id,
        meta=ctx.meta,
        details={"email": email, "role": body.role.value},
    )
    db.commit()
    return _member_out(m, user)


@router.patch("/members/{membership_id}", response_model=MemberOut)
def update_member(
    membership_id: uuid.UUID,
    body: MemberUpdateRequest,
    ctx: TenantContext = Admin,
    db: Session = Depends(get_db),
) -> MemberOut:
    row = db.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(Membership.id == membership_id, Membership.tenant_id == ctx.tenant_id)
    ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail="Member not found")
    m, u = row
    if u.id == ctx.user_id and (body.role not in (None, Role.ADMIN) or body.is_active is False):
        raise HTTPException(status.HTTP_409_CONFLICT, detail="You cannot demote or deactivate yourself")
    other_tenants = (
        db.scalar(
            select(func.count())
            .select_from(Membership)
            .where(Membership.user_id == u.id, Membership.tenant_id != ctx.tenant_id)
        )
        or 0
    )
    if body.is_active is not None and other_tenants:
        # Deactivation is global to the user account; an admin of one tenant must not affect another.
        raise HTTPException(
            status.HTTP_409_CONFLICT, detail="User belongs to other tenants; change role instead"
        )
    changes: dict[str, object] = {}
    if body.role is not None and body.role != m.role:
        changes["role"] = {"from": m.role.value, "to": body.role.value}
        m.role = body.role
    if body.is_active is not None and body.is_active != u.is_active:
        changes["is_active"] = {"from": u.is_active, "to": body.is_active}
        u.is_active = body.is_active
        if not body.is_active:
            db.query(UserSession).filter(UserSession.user_id == u.id).delete()
    if changes:
        # Serialise concurrent member changes in this tenant (prevents two admins demoting each other).
        db.execute(select(Membership.id).where(Membership.tenant_id == ctx.tenant_id).with_for_update())
        db.flush()  # make the new role visible to the last-admin check below
        admins = (
            db.scalar(
                select(func.count())
                .select_from(Membership)
                .join(User, User.id == Membership.user_id)
                .where(
                    Membership.tenant_id == ctx.tenant_id,
                    Membership.role == Role.ADMIN,
                    User.is_active.is_(True),
                )
            )
            or 0
        )
        if admins == 0:
            db.rollback()
            raise HTTPException(
                status.HTTP_409_CONFLICT, detail="The tenant must keep at least one active admin"
            )
        if "role" in changes:
            # Context is resolved per request, so the new role applies at once; revoke sessions anyway
            db.query(UserSession).filter(
                UserSession.user_id == u.id, UserSession.tenant_id == ctx.tenant_id
            ).delete()
        audit.record(
            db,
            action="member.updated",
            tenant_id=ctx.tenant_id,
            actor_user_id=ctx.user_id,
            actor_email=ctx.email,
            target_type="user",
            target_id=u.id,
            meta=ctx.meta,
            details=changes,
        )
        db.commit()
    return _member_out(m, u)
