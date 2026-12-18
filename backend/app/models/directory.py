"""Normalised Active Directory snapshot tables. Every row belongs to exactly one assessment and tenant."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import ForeignKey, Index, String, Text, text
from sqlalchemy.orm import Mapped, mapped_column

from app.domain import AssessmentSource, AssessmentStatus, ObjectType
from app.models.base import Base, created_at_col, pk_uuid, str_enum


class Assessment(Base):
    __tablename__ = "assessments"
    __table_args__ = (Index("ix_assessments_tenant_created", "tenant_id", "created_at"),)

    id: Mapped[uuid.UUID] = pk_uuid()
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(200))
    environment_id: Mapped[str] = mapped_column(String(255))  # e.g. AD DNS domain name
    source: Mapped[AssessmentSource] = mapped_column(str_enum(AssessmentSource, "assessment_source"))
    status: Mapped[AssessmentStatus] = mapped_column(str_enum(AssessmentStatus, "assessment_status"))
    is_synthetic: Mapped[bool] = mapped_column(default=False)
    collected_at: Mapped[datetime]
    collector_name: Mapped[str] = mapped_column(String(100))
    collector_version: Mapped[str] = mapped_column(String(50))
    contract_version: Mapped[str] = mapped_column(String(20))
    ruleset_version: Mapped[str | None] = mapped_column(String(50))
    scope: Mapped[dict[str, Any]] = mapped_column(default=dict)
    collected_attributes: Mapped[list[Any]] = mapped_column(default=list)
    stats: Mapped[dict[str, Any]] = mapped_column(default=dict)
    error_message: Mapped[str | None] = mapped_column(String(500))
    created_by: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = created_at_col()
    completed_at: Mapped[datetime | None]


class _SnapshotMixin:
    id: Mapped[uuid.UUID] = pk_uuid()
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    assessment_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"))


class OrganizationalUnit(_SnapshotMixin, Base):
    __tablename__ = "ad_organizational_units"
    __table_args__ = (Index("ix_ad_ous_scope", "tenant_id", "assessment_id"),)

    distinguished_name: Mapped[str] = mapped_column(String(1024))
    name: Mapped[str] = mapped_column(String(255))
    parent_dn: Mapped[str | None] = mapped_column(String(1024))


class Identity(_SnapshotMixin, Base):
    """An AD user account inside an assessment snapshot."""

    __tablename__ = "ad_identities"
    __table_args__ = (
        Index("ix_ad_identities_scope", "tenant_id", "assessment_id"),
        Index("ix_ad_identities_guid", "tenant_id", "assessment_id", "object_guid", unique=True),
        Index("ix_ad_identities_sam", "tenant_id", "assessment_id", text("lower(sam_account_name)")),
        Index("ix_ad_identities_dept", "tenant_id", "assessment_id", "department"),
    )

    object_guid: Mapped[str] = mapped_column(String(64))
    object_sid: Mapped[str | None] = mapped_column(String(128))
    distinguished_name: Mapped[str] = mapped_column(String(1024))
    sam_account_name: Mapped[str] = mapped_column(String(256))
    user_principal_name: Mapped[str | None] = mapped_column(String(320))
    display_name: Mapped[str | None] = mapped_column(String(256))
    department: Mapped[str | None] = mapped_column(String(256))
    title: Mapped[str | None] = mapped_column(String(256))
    manager_dn: Mapped[str | None] = mapped_column(String(1024))
    owner: Mapped[str | None] = mapped_column(String(256))
    ou_dn: Mapped[str | None] = mapped_column(String(1024))
    description: Mapped[str | None] = mapped_column(String(1024))
    enabled: Mapped[bool | None]  # None = unknown
    admin_count: Mapped[bool | None]
    when_created: Mapped[datetime | None]
    last_logon_at: Mapped[datetime | None]
    password_last_set_at: Mapped[datetime | None]
    account_expires_at: Mapped[datetime | None]
    attribute_status: Mapped[dict[str, Any]] = mapped_column(default=dict)
    # Derived during ingestion
    is_privileged: Mapped[bool] = mapped_column(default=False)
    privileged_groups: Mapped[list[Any]] = mapped_column(default=list)
    direct_group_count: Mapped[int] = mapped_column(default=0)
    effective_group_count: Mapped[int] = mapped_column(default=0)


class Group(_SnapshotMixin, Base):
    __tablename__ = "ad_groups"
    __table_args__ = (
        Index("ix_ad_groups_scope", "tenant_id", "assessment_id"),
        Index("ix_ad_groups_guid", "tenant_id", "assessment_id", "object_guid", unique=True),
    )

    object_guid: Mapped[str] = mapped_column(String(64))
    object_sid: Mapped[str | None] = mapped_column(String(128))
    distinguished_name: Mapped[str] = mapped_column(String(1024))
    sam_account_name: Mapped[str] = mapped_column(String(256))
    name: Mapped[str] = mapped_column(String(256))
    description: Mapped[str | None] = mapped_column(String(1024))
    group_scope: Mapped[str | None] = mapped_column(String(32))
    is_security: Mapped[bool | None]
    ou_dn: Mapped[str | None] = mapped_column(String(1024))
    is_privileged: Mapped[bool] = mapped_column(default=False)
    privilege_tier: Mapped[str | None] = mapped_column(String(32))
    privilege_reason: Mapped[str | None] = mapped_column(String(255))
    direct_member_count: Mapped[int] = mapped_column(default=0)


class Computer(_SnapshotMixin, Base):
    __tablename__ = "ad_computers"
    __table_args__ = (
        Index("ix_ad_computers_scope", "tenant_id", "assessment_id"),
        Index("ix_ad_computers_guid", "tenant_id", "assessment_id", "object_guid", unique=True),
    )

    object_guid: Mapped[str] = mapped_column(String(64))
    object_sid: Mapped[str | None] = mapped_column(String(128))
    distinguished_name: Mapped[str] = mapped_column(String(1024))
    name: Mapped[str] = mapped_column(String(256))
    dns_hostname: Mapped[str | None] = mapped_column(String(512))
    operating_system: Mapped[str | None] = mapped_column(String(256))
    operating_system_version: Mapped[str | None] = mapped_column(String(128))
    ou_dn: Mapped[str | None] = mapped_column(String(1024))
    enabled: Mapped[bool | None]
    last_logon_at: Mapped[datetime | None]
    attribute_status: Mapped[dict[str, Any]] = mapped_column(default=dict)


class GroupMembership(_SnapshotMixin, Base):
    """Direct membership edge: group -> member (user, group or computer)."""

    __tablename__ = "ad_group_memberships"
    __table_args__ = (
        Index("ix_ad_gm_group", "tenant_id", "assessment_id", "group_id"),
        Index("ix_ad_gm_member", "tenant_id", "assessment_id", "member_object_guid"),
    )

    group_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("ad_groups.id", ondelete="CASCADE"))
    member_type: Mapped[ObjectType] = mapped_column(str_enum(ObjectType, "member_type"))
    member_object_guid: Mapped[str] = mapped_column(String(64))
    member_dn: Mapped[str] = mapped_column(String(1024))
    member_name: Mapped[str | None] = mapped_column(Text)
