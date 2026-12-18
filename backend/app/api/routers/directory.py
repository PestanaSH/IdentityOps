"""Identity Explorer, groups and computers. All reads are scoped by tenant and assessment."""

import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Select, and_, func, literal, or_, select
from sqlalchemy.orm import Session, aliased

from app.api.deps import TenantContext, Viewer
from app.db import get_db
from app.detection.snapshot import MAX_NESTING_DEPTH
from app.domain import SEVERITY_ORDER
from app.models import Computer, Finding, Group, GroupMembership, Identity
from app.schemas.api import (
    ComputerOut,
    CountBy,
    FacetsOut,
    FindingBrief,
    GroupDetail,
    GroupListItem,
    GroupMemberOut,
    GroupRef,
    IdentityDetail,
    IdentityListItem,
    Page,
)
from app.services.metrics import OPEN_STATES, severity_rank_expr
from app.services.scoping import get_scoped, resolve_assessment

router = APIRouter(tags=["directory"])
FACET_LIMIT = 500


def like_pattern(q: str) -> str:
    escaped = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


def _paging(page: int, page_size: int) -> tuple[int, int]:
    return max(1, page), min(max(1, page_size), 200)


def _empty_page(page: int, page_size: int) -> Page:  # type: ignore[type-arg]
    return Page(items=[], total=0, page=page, page_size=page_size)


# --------------------------------------------------------------------------------------- identities
@router.get("/identities", response_model=Page[IdentityListItem])
def list_identities(
    assessment_id: uuid.UUID | None = None,
    q: str | None = Query(default=None, max_length=200),
    status: Literal["enabled", "disabled", "unknown"] | None = None,
    department: str | None = Query(default=None, max_length=256),
    ou: str | None = Query(default=None, max_length=1024),
    privileged: bool | None = None,
    has_findings: bool | None = None,
    sort: Literal["name", "last_logon", "groups", "risk"] = "risk",
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = 50,
    ctx: TenantContext = Viewer,
    db: Session = Depends(get_db),
) -> Page[IdentityListItem]:
    page, page_size = _paging(page, page_size)
    a = resolve_assessment(db, ctx.tenant_id, assessment_id)
    if a is None:
        return _empty_page(page, page_size)
    fstats = (
        select(
            Finding.identity_id.label("iid"),
            func.count().label("open_findings"),
            func.max(severity_rank_expr()).label("max_rank"),
            func.max(Finding.score).label("max_score"),
        )
        .where(
            Finding.tenant_id == ctx.tenant_id,
            Finding.assessment_id == a.id,
            Finding.status.in_(OPEN_STATES),
            Finding.identity_id.is_not(None),
        )
        .group_by(Finding.identity_id)
        .subquery()
    )
    stmt: Select = (  # type: ignore[type-arg]
        select(Identity, func.coalesce(fstats.c.open_findings, 0), fstats.c.max_rank)
        .outerjoin(fstats, fstats.c.iid == Identity.id)
        .where(Identity.tenant_id == ctx.tenant_id, Identity.assessment_id == a.id)
    )
    if q:
        pat = like_pattern(q.strip())
        stmt = stmt.where(
            or_(
                Identity.sam_account_name.ilike(pat, escape="\\"),
                Identity.display_name.ilike(pat, escape="\\"),
                Identity.user_principal_name.ilike(pat, escape="\\"),
            )
        )
    if status == "enabled":
        stmt = stmt.where(Identity.enabled.is_(True))
    elif status == "disabled":
        stmt = stmt.where(Identity.enabled.is_(False))
    elif status == "unknown":
        stmt = stmt.where(Identity.enabled.is_(None))
    if department:
        stmt = stmt.where(Identity.department == department)
    if ou:
        stmt = stmt.where(func.lower(Identity.ou_dn) == ou.lower())
    if privileged is not None:
        stmt = stmt.where(Identity.is_privileged.is_(privileged))
    if has_findings is True:
        stmt = stmt.where(fstats.c.open_findings > 0)
    elif has_findings is False:
        stmt = stmt.where(fstats.c.open_findings.is_(None))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    orders: dict[str, list[Any]] = {
        "name": [func.lower(Identity.sam_account_name)],
        "last_logon": [Identity.last_logon_at.asc().nulls_first()],
        "groups": [Identity.direct_group_count.desc()],
        "risk": [fstats.c.max_score.desc().nulls_last(), func.lower(Identity.sam_account_name)],
    }
    order = orders[sort]
    rows = db.execute(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()
    items = []
    for ident, n_open, max_rank in rows:
        item = IdentityListItem.model_validate(ident)
        item.open_findings = n_open
        item.max_severity = SEVERITY_ORDER[max_rank] if max_rank is not None and max_rank >= 0 else None
        items.append(item)
    return Page(items=items, total=total, page=page, page_size=page_size)


@router.get("/identities/facets", response_model=FacetsOut)
def identity_facets(
    assessment_id: uuid.UUID | None = None, ctx: TenantContext = Viewer, db: Session = Depends(get_db)
) -> FacetsOut:
    a = resolve_assessment(db, ctx.tenant_id, assessment_id)
    if a is None:
        return FacetsOut(departments=[], organizational_units=[])
    scope = and_(Identity.tenant_id == ctx.tenant_id, Identity.assessment_id == a.id)
    depts = db.execute(
        select(Identity.department, func.count())
        .where(scope, Identity.department.is_not(None))
        .group_by(Identity.department)
        .order_by(Identity.department)
        .limit(FACET_LIMIT)
    ).all()
    ous = db.execute(
        select(Identity.ou_dn, func.count())
        .where(scope, Identity.ou_dn.is_not(None))
        .group_by(Identity.ou_dn)
        .order_by(Identity.ou_dn)
        .limit(FACET_LIMIT)
    ).all()
    return FacetsOut(
        departments=[CountBy(key=k, count=n) for k, n in depts],
        organizational_units=[CountBy(key=k, count=n) for k, n in ous],
    )


def _group_closure(
    db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID, member_guid: str
) -> list[GroupRef]:
    """Direct and nested group membership via a recursive CTE (cycle-safe through depth limit + DISTINCT)."""
    gm, g = GroupMembership, Group
    base = (
        select(gm.group_id.label("group_id"), literal(1).label("depth"))
        .where(
            gm.tenant_id == tenant_id, gm.assessment_id == assessment_id, gm.member_object_guid == member_guid
        )
        .cte("closure", recursive=True)
    )
    parent_g = aliased(Group)
    gm2 = aliased(GroupMembership)
    rec = (
        select(gm2.group_id, (base.c.depth + 1))
        .join(parent_g, and_(parent_g.id == base.c.group_id))
        .join(
            gm2,
            and_(
                gm2.member_object_guid == parent_g.object_guid,
                gm2.tenant_id == tenant_id,
                gm2.assessment_id == assessment_id,
            ),
        )
        .where(base.c.depth <= MAX_NESTING_DEPTH)
    )
    closure = base.union(rec)
    rows = db.execute(
        select(g, func.min(closure.c.depth))
        .join(closure, closure.c.group_id == g.id)
        .where(g.tenant_id == tenant_id)
        .group_by(g.id)
        .order_by(g.is_privileged.desc(), g.name)
    ).all()
    return [
        GroupRef(
            id=grp.id,
            name=grp.name,
            is_privileged=grp.is_privileged,
            privilege_tier=grp.privilege_tier,
            via="direct" if depth == 1 else "nested",
        )
        for grp, depth in rows
    ]


@router.get("/identities/{identity_id}", response_model=IdentityDetail)
def get_identity(
    identity_id: uuid.UUID, ctx: TenantContext = Viewer, db: Session = Depends(get_db)
) -> IdentityDetail:
    ident = get_scoped(db, Identity, ctx.tenant_id, identity_id, "Identity")
    out = IdentityDetail.model_validate(ident)
    if ident.manager_dn:
        mgr = db.scalar(
            select(Identity).where(
                Identity.tenant_id == ctx.tenant_id,
                Identity.assessment_id == ident.assessment_id,
                func.lower(Identity.distinguished_name) == ident.manager_dn.lower(),
            )
        )
        if mgr:
            out.manager_id, out.manager_name = mgr.id, mgr.display_name or mgr.sam_account_name
    out.groups = _group_closure(db, ctx.tenant_id, ident.assessment_id, ident.object_guid)
    findings = db.scalars(
        select(Finding)
        .where(Finding.tenant_id == ctx.tenant_id, Finding.identity_id == ident.id)
        .order_by(Finding.score.desc())
    )
    out.findings = [FindingBrief.model_validate(f) for f in findings]
    return out


# --------------------------------------------------------------------------------------- groups
@router.get("/groups", response_model=Page[GroupListItem])
def list_groups(
    assessment_id: uuid.UUID | None = None,
    q: str | None = Query(default=None, max_length=200),
    privileged: bool | None = None,
    sort: Literal["name", "members"] = "name",
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = 50,
    ctx: TenantContext = Viewer,
    db: Session = Depends(get_db),
) -> Page[GroupListItem]:
    page, page_size = _paging(page, page_size)
    a = resolve_assessment(db, ctx.tenant_id, assessment_id)
    if a is None:
        return _empty_page(page, page_size)
    stmt = select(Group).where(Group.tenant_id == ctx.tenant_id, Group.assessment_id == a.id)
    if q:
        pat = like_pattern(q.strip())
        stmt = stmt.where(or_(Group.name.ilike(pat, escape="\\"), Group.description.ilike(pat, escape="\\")))
    if privileged is not None:
        stmt = stmt.where(Group.is_privileged.is_(privileged))
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    order = (
        [Group.is_privileged.desc(), func.lower(Group.name)]
        if sort == "name"
        else [Group.direct_member_count.desc(), func.lower(Group.name)]
    )
    rows = db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size))
    return Page(
        items=[GroupListItem.model_validate(g) for g in rows], total=total, page=page, page_size=page_size
    )


@router.get("/groups/{group_id}", response_model=GroupDetail)
def get_group(group_id: uuid.UUID, ctx: TenantContext = Viewer, db: Session = Depends(get_db)) -> GroupDetail:
    grp = get_scoped(db, Group, ctx.tenant_id, group_id, "Group")
    out = GroupDetail.model_validate(grp)
    member_ident = aliased(Identity)
    member_group = aliased(Group)
    rows = db.execute(
        select(GroupMembership, member_ident.id, member_ident.enabled, member_group.id)
        .outerjoin(
            member_ident,
            and_(
                member_ident.object_guid == GroupMembership.member_object_guid,
                member_ident.tenant_id == ctx.tenant_id,
                member_ident.assessment_id == grp.assessment_id,
            ),
        )
        .outerjoin(
            member_group,
            and_(
                member_group.object_guid == GroupMembership.member_object_guid,
                member_group.tenant_id == ctx.tenant_id,
                member_group.assessment_id == grp.assessment_id,
            ),
        )
        .where(GroupMembership.tenant_id == ctx.tenant_id, GroupMembership.group_id == grp.id)
        .order_by(GroupMembership.member_type, GroupMembership.member_name)
        .limit(2000)
    ).all()
    out.members = [
        GroupMemberOut(
            member_type=m.member_type,
            member_dn=m.member_dn,
            member_name=m.member_name,
            identity_id=iid,
            group_id=gid,
            enabled=enabled,
        )
        for m, iid, enabled, gid in rows
    ]
    out.member_of = _group_closure(db, ctx.tenant_id, grp.assessment_id, grp.object_guid)
    return out


# --------------------------------------------------------------------------------------- computers
@router.get("/computers", response_model=Page[ComputerOut])
def list_computers(
    assessment_id: uuid.UUID | None = None,
    q: str | None = Query(default=None, max_length=200),
    page: int = Query(default=1, ge=1, le=10_000),
    page_size: int = 50,
    ctx: TenantContext = Viewer,
    db: Session = Depends(get_db),
) -> Page[ComputerOut]:
    page, page_size = _paging(page, page_size)
    a = resolve_assessment(db, ctx.tenant_id, assessment_id)
    if a is None:
        return _empty_page(page, page_size)
    stmt = select(Computer).where(Computer.tenant_id == ctx.tenant_id, Computer.assessment_id == a.id)
    if q:
        pat = like_pattern(q.strip())
        stmt = stmt.where(
            or_(Computer.name.ilike(pat, escape="\\"), Computer.operating_system.ilike(pat, escape="\\"))
        )
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(Computer.name).offset((page - 1) * page_size).limit(page_size))
    return Page(
        items=[ComputerOut.model_validate(c) for c in rows], total=total, page=page, page_size=page_size
    )
