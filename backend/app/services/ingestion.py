"""Collection document -> immutable assessment snapshot -> detection -> findings.

Demo data and real imports share this exact path (see ARCHITECTURE.md, D5).
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import insert, select
from sqlalchemy.orm import Session

from app.detection.engine import run_rules
from app.detection.limits import DeadlineExceeded, check_deadline
from app.detection.registry import RULESET_VERSION
from app.detection.snapshot import GraphLimitError
from app.domain import AssessmentSource, AssessmentStatus, FindingStatus, ObjectType
from app.models import (
    Assessment,
    Computer,
    Finding,
    FindingStatusHistory,
    Group,
    GroupMembership,
    Identity,
    OrganizationalUnit,
)
from app.models.base import utcnow
from app.schemas.collection import CollectionDocument
from app.services.normalize import normalize
from app.services.rules_sync import sync_rules

log = logging.getLogger(__name__)

_CHUNK = 2_000


class IngestionError(Exception):
    """Raised for data problems that should be reported to the caller (safe message)."""


def fingerprint(tenant_id: uuid.UUID, environment_id: str, rule_id: str, object_guid: str) -> str:
    raw = f"{tenant_id}:{environment_id.lower()}:{rule_id}:{object_guid.lower()}"
    return hashlib.sha256(raw.encode()).hexdigest()


def _bulk(db: Session, model: type, rows: Sequence[Mapping[str, Any]]) -> None:
    for i in range(0, len(rows), _CHUNK):
        check_deadline()
        db.execute(insert(model), rows[i : i + _CHUNK])


def ingest_collection(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID | None,
    doc: CollectionDocument,
    source: AssessmentSource,
    name: str,
    now: datetime | None = None,
) -> Assessment:
    """Create and process an assessment synchronously (CLI seeding and tests). Flushes; caller commits."""
    assessment = create_assessment(
        db, tenant_id=tenant_id, user_id=user_id, doc=doc, source=source, name=name
    )
    return process_assessment(db, assessment, doc, now=now)


def validate_source(doc: CollectionDocument, source: AssessmentSource) -> None:
    if doc.synthetic and source != AssessmentSource.DEMO:
        raise IngestionError("Synthetic collections can only be loaded through demo mode")


def create_assessment(
    db: Session,
    *,
    tenant_id: uuid.UUID,
    user_id: uuid.UUID | None,
    doc: CollectionDocument,
    source: AssessmentSource,
    name: str,
) -> Assessment:
    """Register a new assessment in `processing` state (flushes, does not commit)."""
    validate_source(doc, source)
    assessment = Assessment(
        tenant_id=tenant_id,
        name=name,
        environment_id=doc.environment.domain_dns_name.lower(),
        source=source,
        status=AssessmentStatus.PROCESSING,
        is_synthetic=doc.synthetic,
        collected_at=doc.collected_at,
        collector_name=doc.collector.name,
        collector_version=doc.collector.version,
        contract_version=doc.contract_version,
        ruleset_version=RULESET_VERSION,
        scope=doc.scope.model_dump(),
        collected_attributes=sorted(doc.collected_attributes.user),
        created_by=user_id,
    )
    db.add(assessment)
    db.flush()
    return assessment


def process_assessment(
    db: Session, assessment: Assessment, doc: CollectionDocument, *, now: datetime | None = None
) -> Assessment:
    """Normalise, persist and run detection for a `processing` assessment. Flushes; caller commits.

    Raises IngestionError (safe message) for data problems, including the processing time limit when the
    caller runs it under `app.detection.limits.deadline`.
    """
    try:
        return _process(db, assessment, doc, now=now)
    except DeadlineExceeded:
        raise IngestionError(
            "Processing time limit exceeded; the collection is too large to analyse"
        ) from None


def _process(
    db: Session, assessment: Assessment, doc: CollectionDocument, *, now: datetime | None
) -> Assessment:
    validate_source(doc, assessment.source)
    now = now or utcnow()
    sync_rules(db)
    tenant_id = assessment.tenant_id
    aid = assessment.id
    scope = {"tenant_id": tenant_id, "assessment_id": aid}

    # Detection reference time = collection time (evidence is evaluated as of when it was collected)
    try:
        norm = normalize(doc, now=doc.collected_at)
    except GraphLimitError as exc:
        raise IngestionError(str(exc)) from None

    _bulk(
        db,
        OrganizationalUnit,
        [{**scope, "distinguished_name": dn, "name": nm, "parent_dn": parent} for dn, nm, parent in norm.ous],
    )

    identity_ids: dict[str, uuid.UUID] = {}
    identity_rows = []
    for ni in norm.identities:
        r = ni.record
        iid = uuid.uuid4()
        identity_ids[r.object_guid] = iid
        identity_rows.append(
            {
                **scope,
                "id": iid,
                "object_guid": r.object_guid,
                "object_sid": ni.object_sid,
                "distinguished_name": r.distinguished_name,
                "sam_account_name": r.sam_account_name,
                "user_principal_name": r.user_principal_name,
                "display_name": r.display_name,
                "department": r.department,
                "title": r.title,
                "manager_dn": r.manager_dn,
                "owner": r.owner,
                "ou_dn": r.ou_dn,
                "description": r.description,
                "enabled": r.enabled,
                "admin_count": r.admin_count,
                "when_created": r.when_created,
                "last_logon_at": r.last_logon_at,
                "password_last_set_at": r.password_last_set_at,
                "account_expires_at": r.account_expires_at,
                "attribute_status": {k: v.value for k, v in r.attr.items()},
                "is_privileged": r.is_privileged,
                "privileged_groups": [p.as_dict() for p in r.privileged_groups],
                "direct_group_count": len(r.direct_groups),
                "effective_group_count": len(r.effective_groups),
            }
        )
    _bulk(db, Identity, identity_rows)

    group_ids: dict[str, uuid.UUID] = {}
    direct_counts = Counter(e.group_guid for e in norm.edges)
    group_rows = []
    for g in norm.groups:
        gid = uuid.uuid4()
        group_ids[g.object_guid] = gid
        meta = norm.group_meta[g.object_guid]
        group_rows.append(
            {
                **scope,
                "id": gid,
                "object_guid": g.object_guid,
                "object_sid": g.object_sid,
                "distinguished_name": g.distinguished_name,
                "sam_account_name": g.sam_account_name,
                "name": g.name,
                "description": meta["description"],
                "group_scope": meta["group_scope"],
                "is_security": meta["is_security"],
                "ou_dn": meta["ou_dn"],
                "is_privileged": g.privilege_tier is not None,
                "privilege_tier": g.privilege_tier,
                "privilege_reason": g.privilege_reason,
                "direct_member_count": direct_counts.get(g.object_guid, 0),
            }
        )
    _bulk(db, Group, group_rows)

    _bulk(
        db,
        Computer,
        [
            {
                **scope,
                "object_guid": c.object_guid,
                "object_sid": c.object_sid,
                "distinguished_name": c.distinguished_name,
                "name": c.name,
                "dns_hostname": c.dns_hostname,
                "operating_system": c.operating_system,
                "operating_system_version": c.operating_system_version,
                "ou_dn": c.ou_dn,
                "enabled": c.enabled,
                "last_logon_at": c.last_logon_at,
                "attribute_status": c.attribute_status,
            }
            for c in norm.computers
        ],
    )

    _bulk(
        db,
        GroupMembership,
        [
            {
                **scope,
                "group_id": group_ids[e.group_guid],
                "member_type": e.member_type,
                "member_object_guid": e.member_guid,
                "member_dn": e.member_dn,
                "member_name": e.member_name,
            }
            for e in norm.edges
        ],
    )

    # ------------------------------------------------------------------ detection
    drafts = run_rules(norm.snapshot)
    # Acceptances are valid until a wall-clock date (not the collection date of the new snapshot).
    carried = _accepted_risk_carryover(db, tenant_id, assessment, valid_at=utcnow())
    finding_rows = []
    history_rows = []
    for d in drafts:
        fid = uuid.uuid4()
        fp = fingerprint(tenant_id, assessment.environment_id, d.rule_id, d.object_guid)
        status = FindingStatus.OPEN
        prev = carried.get(fp)
        # Re-review is forced when the rule version, severity or material facts (e.g. the set of privileged
        # groups) changed since the risk was accepted.
        accepted_until = None
        if prev is not None and prev[2] is not None and prev[2] == d.material_digest:
            status = FindingStatus.ACCEPTED_RISK
            prev_id, prev_reason, accepted_until = prev[0], prev[1], prev[3]
            history_rows.append(
                {
                    "tenant_id": tenant_id,
                    "finding_id": fid,
                    "from_status": FindingStatus.OPEN,
                    "to_status": FindingStatus.ACCEPTED_RISK,
                    "reason": f"Carried over from finding {prev_id} (accepted risk until "
                    f"{accepted_until:%Y-%m-%d}): {prev_reason or ''}"[:2000],
                    "changed_by": None,
                    "changed_at": now,
                }
            )
        finding_rows.append(
            {
                "id": fid,
                **scope,
                "rule_id": d.rule_id,
                "rule_version": d.rule_version,
                "identity_id": identity_ids.get(d.object_guid) if d.object_type == ObjectType.USER else None,
                "object_type": d.object_type,
                "object_guid": d.object_guid,
                "object_label": d.object_label[:512],
                "category": d.category,
                "severity": d.severity,
                "confidence": d.confidence,
                "score": d.score,
                "title": d.title[:300],
                "description": d.description,
                "evidence": d.evidence,
                "score_breakdown": d.score_breakdown,
                "recommendation": d.recommendation,
                "status": status,
                "fingerprint": fp,
                "material_digest": d.material_digest,
                "accepted_until": accepted_until,
                "detected_at": now,
                "updated_at": now,
            }
        )
    _bulk(db, Finding, finding_rows)
    if history_rows:
        _bulk(db, FindingStatusHistory, history_rows)

    sev = Counter(d.severity.value for d in drafts)
    assessment.stats = {
        **norm.stats,
        "findings": len(drafts),
        "findings_by_severity": dict(sev),
        "accepted_risk_carried_over": len(history_rows),
    }
    assessment.status = AssessmentStatus.COMPLETED
    assessment.completed_at = utcnow()
    db.flush()
    return assessment


def _accepted_risk_carryover(
    db: Session, tenant_id: uuid.UUID, current: Assessment, *, valid_at: datetime
) -> dict[str, tuple[uuid.UUID, str | None, str | None, datetime]]:
    """Unexpired accepted-risk decisions from the latest previous completed assessment of the environment."""
    prev = db.scalar(
        select(Assessment)
        .where(
            Assessment.tenant_id == tenant_id,
            Assessment.environment_id == current.environment_id,
            Assessment.status == AssessmentStatus.COMPLETED,
            Assessment.id != current.id,
        )
        .order_by(Assessment.created_at.desc())
        .limit(1)
    )
    if prev is None:
        return {}
    rows = db.execute(
        select(Finding.id, Finding.fingerprint, Finding.material_digest, Finding.accepted_until).where(
            Finding.tenant_id == tenant_id,
            Finding.assessment_id == prev.id,
            Finding.status == FindingStatus.ACCEPTED_RISK,
            Finding.accepted_until.is_not(None),
            Finding.accepted_until > valid_at,
        )
    ).all()
    if not rows:
        return {}
    reasons: dict[uuid.UUID, str | None] = {}
    for fid, reason in db.execute(
        select(FindingStatusHistory.finding_id, FindingStatusHistory.reason)
        .where(
            FindingStatusHistory.tenant_id == tenant_id,
            FindingStatusHistory.finding_id.in_([r.id for r in rows]),
            FindingStatusHistory.to_status == FindingStatus.ACCEPTED_RISK,
        )
        .order_by(FindingStatusHistory.changed_at)
    ):
        reasons[fid] = reason
    return {
        r.fingerprint: (r.id, reasons.get(r.id), r.material_digest, r.accepted_until)
        for r in rows
        if r.accepted_until is not None
    }
