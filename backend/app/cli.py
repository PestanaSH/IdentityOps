"""Operator CLI.

python -m app.cli seed-demo            # two synthetic tenants, demo users, assessment history
python -m app.cli create-admin ...     # bootstrap a real tenant + administrator (prompts for password)
python -m app.cli sync-rules           # upsert the rule catalogue
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import secrets
import sys
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db import get_sessionmaker
from app.demo.generator import generate
from app.domain import AssessmentSource, FindingStatus, Role
from app.models import Assessment, Finding, FindingStatusHistory, Membership, Tenant, User
from app.models.base import utcnow
from app.schemas.collection import CollectionDocument
from app.security.passwords import hash_password, password_policy_error
from app.services import audit
from app.services.ingestion import ingest_collection
from app.services.rules_sync import sync_rules


@dataclass(frozen=True)
class DemoTenantSpec:
    slug: str
    name: str
    scale: float
    history: list[tuple[int, int]]  # (days ago, extra stale accounts) per snapshot
    users: list[tuple[str, str, Role]]


DEMO_TENANTS = [
    DemoTenantSpec(
        slug="northbridge",
        name="Northbridge Demo Ltd (synthetic)",
        scale=1.0,
        history=[(90, 18), (60, 12), (30, 6), (0, 0)],
        users=[
            ("admin@northbridge.example", "Nora Admin", Role.ADMIN),
            ("analyst@northbridge.example", "Sam Analyst", Role.ANALYST),
            ("viewer@northbridge.example", "Vic Viewer", Role.VIEWER),
        ],
    ),
    DemoTenantSpec(
        slug="southfield",
        name="Southfield Demo Inc (synthetic)",
        scale=0.6,
        history=[(0, 0)],
        users=[("admin@southfield.example", "Sol Admin", Role.ADMIN)],
    ),
]


def _ensure_tenant(db: Session, slug: str, name: str) -> Tenant:
    t = db.scalar(select(Tenant).where(Tenant.slug == slug))
    if t is None:
        t = Tenant(slug=slug, name=name)
        db.add(t)
        db.flush()
    return t


def _ensure_user(
    db: Session, tenant: Tenant, email: str, full_name: str, role: Role, password: str, reset: bool
) -> bool:
    u = db.scalar(select(User).where(User.email == email))
    created = False
    if u is None:
        u = User(email=email, full_name=full_name, password_hash=hash_password(password))
        db.add(u)
        db.flush()
        created = True
    elif reset:
        u.password_hash = hash_password(password)
        u.failed_login_count, u.locked_until, u.is_active = 0, None, True
    if (
        db.scalar(select(Membership).where(Membership.user_id == u.id, Membership.tenant_id == tenant.id))
        is None
    ):
        db.add(Membership(user_id=u.id, tenant_id=tenant.id, role=role))
    return created or reset


def seed_demo(reset_passwords: bool) -> int:
    password = os.environ.get("SEED_DEMO_PASSWORD") or ""
    generated = False
    if not password:
        password = secrets.token_urlsafe(14)
        generated = True
    if err := password_policy_error(password):
        print(f"SEED_DEMO_PASSWORD rejected: {err}", file=sys.stderr)
        return 2
    now = utcnow().replace(microsecond=0)
    any_password_set = False
    with get_sessionmaker()() as db:
        sync_rules(db)
        for spec in DEMO_TENANTS:
            tenant = _ensure_tenant(db, spec.slug, spec.name)
            for email, name, role in spec.users:
                any_password_set |= _ensure_user(db, tenant, email, name, role, password, reset_passwords)
            db.commit()
            if db.scalar(select(Assessment.id).where(Assessment.tenant_id == tenant.id).limit(1)):
                print(f"[{tenant.slug}] assessments already present - skipping dataset")
                continue
            seed = int(hashlib.sha256(tenant.slug.encode()).hexdigest()[:8], 16)
            for days_ago, extra in spec.history:
                collected = now - timedelta(days=days_ago)
                raw, _ = generate(
                    domain=f"{tenant.slug}.example",
                    seed=seed,
                    now=collected,
                    scale=spec.scale,
                    history_extra=extra,
                )
                label = (
                    "Current synthetic assessment"
                    if days_ago == 0
                    else f"Synthetic assessment (-{days_ago}d)"
                )
                a = ingest_collection(
                    db,
                    tenant_id=tenant.id,
                    user_id=None,
                    doc=CollectionDocument.model_validate(raw),
                    source=AssessmentSource.DEMO,
                    name=label,
                    now=now,
                )
                audit.record(
                    db,
                    action="assessment.demo",
                    tenant_id=tenant.id,
                    actor_email="cli:seed-demo",
                    target_type="assessment",
                    target_id=a.id,
                    details={"stats": a.stats},
                )
                if days_ago == 30:
                    _accept_ceo_risk(db, tenant.id, a.id)
                db.commit()
                print(f"[{tenant.slug}] {label}: {a.stats['users']} users, {a.stats['findings']} findings")
    print("\nDemo users (synthetic tenants):")
    for spec in DEMO_TENANTS:
        for email, _, role in spec.users:
            print(f"  {email:<32} role={role.value:<8} tenant={spec.slug}")
    if any_password_set:
        if generated:
            print(f"\nGenerated demo password (shown once): {password}")
        else:
            print("\nDemo password: value of SEED_DEMO_PASSWORD")
    else:
        print("\nExisting demo users kept their passwords (use --reset-passwords to change them).")
    return 0


def _accept_ceo_risk(db: Session, tenant_id: object, assessment_id: object) -> None:
    """Demonstrates accepted-risk carry-over: the CEO has no manager by design."""
    f = next(
        (
            cand
            for cand in db.scalars(
                select(Finding).where(
                    Finding.tenant_id == tenant_id,
                    Finding.assessment_id == assessment_id,
                    Finding.rule_id == "IO-AD-005",
                )
            )
            if cand.evidence.get("department", {}).get("value") == "Executive"
        ),
        None,
    )
    if f is None:
        return
    f.status = FindingStatus.ACCEPTED_RISK
    f.accepted_until = utcnow() + timedelta(days=180)
    db.add(
        FindingStatusHistory(
            tenant_id=f.tenant_id,
            finding_id=f.id,
            from_status=FindingStatus.OPEN,
            to_status=FindingStatus.ACCEPTED_RISK,
            changed_by=None,
            reason="Top of the reporting hierarchy has no manager by design (seeded example).",
        )
    )


def create_admin(args: argparse.Namespace) -> int:
    password = os.environ.get("IDENTITYOPS_ADMIN_PASSWORD") or getpass.getpass("Administrator password: ")
    if err := password_policy_error(password):
        print(err, file=sys.stderr)
        return 2
    with get_sessionmaker()() as db:
        sync_rules(db)
        tenant = _ensure_tenant(db, args.tenant_slug, args.tenant_name)
        if db.scalar(select(User).where(User.email == args.email.lower())):
            print("A user with this email already exists", file=sys.stderr)
            return 1
        _ensure_user(db, tenant, args.email.lower(), args.full_name, Role.ADMIN, password, reset=False)
        audit.record(
            db,
            action="member.created",
            tenant_id=tenant.id,
            actor_email="cli:create-admin",
            details={"email": args.email.lower(), "role": "admin"},
        )
        db.commit()
    print(
        f"Administrator {args.email} created for tenant '{args.tenant_slug}' at {utcnow():%Y-%m-%d %H:%M} UTC"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="identityops")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("seed-demo", help="Create synthetic demo tenants, users and assessments")
    s.add_argument("--reset-passwords", action="store_true")
    c = sub.add_parser("create-admin", help="Create a tenant administrator")
    c.add_argument("--tenant-slug", required=True)
    c.add_argument("--tenant-name", required=True)
    c.add_argument("--email", required=True)
    c.add_argument("--full-name", required=True)
    sub.add_parser("sync-rules", help="Synchronise the detection rule catalogue")
    sub.add_parser("maintenance", help="Fail stale assessments and reopen expired risk acceptances")
    args = parser.parse_args(argv)
    if args.cmd == "maintenance":
        from app.services import maintenance

        print(maintenance.run_once())
        return 0
    if args.cmd == "seed-demo":
        return seed_demo(args.reset_passwords)
    if args.cmd == "create-admin":
        return create_admin(args)
    with get_sessionmaker()() as db:
        sync_rules(db)
        db.commit()
    print("Rule catalogue synchronised")
    return 0


if __name__ == "__main__":
    sys.exit(main())
