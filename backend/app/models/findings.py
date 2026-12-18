import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Float, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.domain import Confidence, FindingStatus, ObjectType, RiskCategory, Severity
from app.models.base import Base, created_at_col, pk_uuid, str_enum


class DetectionRule(Base):
    """Catalogue of rules, synchronised from code (app.detection.registry) at startup/migration."""

    __tablename__ = "detection_rules"

    rule_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    version: Mapped[str] = mapped_column(String(20))
    name: Mapped[str] = mapped_column(String(200))
    category: Mapped[RiskCategory] = mapped_column(str_enum(RiskCategory, "risk_category"))
    default_severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"))
    description: Mapped[str] = mapped_column(Text)
    rationale: Mapped[str] = mapped_column(Text)
    parameters: Mapped[dict[str, Any]] = mapped_column(default=dict)
    enabled: Mapped[bool] = mapped_column(default=True)
    updated_at: Mapped[datetime] = created_at_col()


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("ix_findings_scope", "tenant_id", "assessment_id"),
        Index("ix_findings_triage", "tenant_id", "assessment_id", "status", "severity"),
        Index("ix_findings_identity", "tenant_id", "identity_id"),
        Index("ix_findings_fingerprint", "tenant_id", "fingerprint"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"))
    rule_id: Mapped[str] = mapped_column(ForeignKey("detection_rules.rule_id"))
    rule_version: Mapped[str] = mapped_column(String(20))
    identity_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("ad_identities.id", ondelete="CASCADE"))
    object_type: Mapped[ObjectType] = mapped_column(str_enum(ObjectType, "object_type"))
    object_guid: Mapped[str] = mapped_column(String(64))
    object_label: Mapped[str] = mapped_column(String(512))
    category: Mapped[RiskCategory] = mapped_column(str_enum(RiskCategory, "risk_category"))
    severity: Mapped[Severity] = mapped_column(str_enum(Severity, "severity"))
    confidence: Mapped[Confidence] = mapped_column(str_enum(Confidence, "confidence"))
    score: Mapped[float] = mapped_column(Float)
    title: Mapped[str] = mapped_column(String(300))
    description: Mapped[str] = mapped_column(Text)
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)
    score_breakdown: Mapped[dict[str, Any]] = mapped_column(default=dict)
    recommendation: Mapped[str] = mapped_column(Text)
    status: Mapped[FindingStatus] = mapped_column(str_enum(FindingStatus, "finding_status"))
    fingerprint: Mapped[str] = mapped_column(String(64))
    material_digest: Mapped[str | None] = mapped_column(String(64))
    # Validity of an accepted-risk decision; expired acceptances are reopened by the maintenance sweep.
    accepted_until: Mapped[datetime | None]
    detected_at: Mapped[datetime]
    updated_at: Mapped[datetime]


class FindingNote(Base):
    __tablename__ = "finding_notes"
    __table_args__ = (Index("ix_finding_notes_finding", "tenant_id", "finding_id"),)

    id: Mapped[uuid.UUID] = pk_uuid()
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"))
    author_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at_col()


class FindingStatusHistory(Base):
    __tablename__ = "finding_status_history"
    __table_args__ = (Index("ix_finding_history_finding", "tenant_id", "finding_id"),)

    id: Mapped[uuid.UUID] = pk_uuid()
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    finding_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"))
    from_status: Mapped[FindingStatus | None] = mapped_column(str_enum(FindingStatus, "from_status"))
    to_status: Mapped[FindingStatus] = mapped_column(str_enum(FindingStatus, "to_status"))
    reason: Mapped[str | None] = mapped_column(Text)
    changed_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    changed_at: Mapped[datetime] = created_at_col()
