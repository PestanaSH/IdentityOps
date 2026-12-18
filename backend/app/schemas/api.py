"""Request/response models for API v1."""

import uuid
from datetime import date, datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, EmailStr, StringConstraints

from app.domain import (
    AssessmentSource,
    AssessmentStatus,
    Confidence,
    FindingStatus,
    ObjectType,
    RiskCategory,
    Role,
    Severity,
)


class ORM(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Page[T](BaseModel):
    items: list[T]
    total: int
    page: int
    page_size: int


class ValidationIssue(BaseModel):
    loc: list[str]
    msg: str


class ErrorBody(BaseModel):
    code: str
    message: str
    request_id: str | None = None
    # Only on 422 request validation errors (never contains submitted values)
    details: list[ValidationIssue] | None = None
    error_count: int | None = None


class ErrorResponse(BaseModel):
    error: ErrorBody


# ---------------------------------------------------------------- auth
class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    tenant_slug: Annotated[str, StringConstraints(max_length=64, pattern=r"^[a-z0-9-]+$")] | None = None


class TenantOut(ORM):
    id: uuid.UUID
    name: str
    slug: str


class MeResponse(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str
    role: Role
    tenant: TenantOut
    session_expires_at: datetime


# ---------------------------------------------------------------- assessments
class AssessmentOut(ORM):
    id: uuid.UUID
    name: str
    environment_id: str
    source: AssessmentSource
    status: AssessmentStatus
    is_synthetic: bool
    collected_at: datetime
    collector_name: str
    collector_version: str
    contract_version: str
    ruleset_version: str | None
    scope: dict[str, Any]
    collected_attributes: list[Any]
    stats: dict[str, Any]
    error_message: str | None
    created_at: datetime
    completed_at: datetime | None


class LatestAssessments(BaseModel):
    completed: AssessmentOut | None
    in_progress: AssessmentOut | None
    last_failed: AssessmentOut | None


class DemoAssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)] = (
        "Synthetic demo assessment"
    )


# ---------------------------------------------------------------- dashboard
class CountBy(BaseModel):
    key: str
    count: int


class TrendPoint(BaseModel):
    assessment_id: uuid.UUID
    assessment_name: str
    collected_at: datetime
    total_findings: int
    by_severity: dict[str, int]


class FindingBrief(ORM):
    id: uuid.UUID
    rule_id: str
    title: str
    object_label: str
    identity_id: uuid.UUID | None
    category: RiskCategory
    severity: Severity
    confidence: Confidence
    score: float
    status: FindingStatus
    accepted_until: datetime | None = None
    detected_at: datetime


class DashboardSummary(BaseModel):
    assessment: AssessmentOut | None
    total_identities: int
    enabled_identities: int
    disabled_identities: int
    unknown_status_identities: int
    privileged_identities: int
    total_groups: int
    total_computers: int
    open_findings: int
    findings_by_severity: list[CountBy]
    findings_by_category: list[CountBy]
    findings_by_status: list[CountBy]
    top_findings: list[FindingBrief]
    recent_findings: list[FindingBrief]
    trend: list[TrendPoint]


# ---------------------------------------------------------------- identities
class IdentityListItem(ORM):
    id: uuid.UUID
    sam_account_name: str
    display_name: str | None
    user_principal_name: str | None
    department: str | None
    title: str | None
    ou_dn: str | None
    enabled: bool | None
    is_privileged: bool
    last_logon_at: datetime | None
    direct_group_count: int
    open_findings: int = 0
    max_severity: Severity | None = None


class GroupRef(BaseModel):
    id: uuid.UUID
    name: str
    is_privileged: bool
    privilege_tier: str | None
    via: str  # direct | nested


class IdentityDetail(ORM):
    id: uuid.UUID
    assessment_id: uuid.UUID
    object_guid: str
    object_sid: str | None
    distinguished_name: str
    sam_account_name: str
    user_principal_name: str | None
    display_name: str | None
    department: str | None
    title: str | None
    manager_dn: str | None
    manager_id: uuid.UUID | None = None
    manager_name: str | None = None
    owner: str | None
    ou_dn: str | None
    description: str | None
    enabled: bool | None
    admin_count: bool | None
    when_created: datetime | None
    last_logon_at: datetime | None
    password_last_set_at: datetime | None
    account_expires_at: datetime | None
    attribute_status: dict[str, Any]
    is_privileged: bool
    privileged_groups: list[Any]
    direct_group_count: int
    effective_group_count: int
    groups: list[GroupRef] = []
    findings: list[FindingBrief] = []


class FacetsOut(BaseModel):
    departments: list[CountBy]
    organizational_units: list[CountBy]


# ---------------------------------------------------------------- groups / computers
class GroupListItem(ORM):
    id: uuid.UUID
    name: str
    sam_account_name: str
    description: str | None
    group_scope: str | None
    is_security: bool | None
    is_privileged: bool
    privilege_tier: str | None
    privilege_reason: str | None
    direct_member_count: int
    ou_dn: str | None


class GroupMemberOut(BaseModel):
    member_type: ObjectType
    member_dn: str
    member_name: str | None
    identity_id: uuid.UUID | None = None
    group_id: uuid.UUID | None = None
    enabled: bool | None = None


class GroupDetail(GroupListItem):
    distinguished_name: str
    object_sid: str | None
    members: list[GroupMemberOut] = []
    member_of: list[GroupRef] = []


class ComputerOut(ORM):
    id: uuid.UUID
    name: str
    dns_hostname: str | None
    operating_system: str | None
    operating_system_version: str | None
    ou_dn: str | None
    enabled: bool | None
    last_logon_at: datetime | None
    attribute_status: dict[str, Any]


# ---------------------------------------------------------------- findings
class FindingNoteOut(ORM):
    id: uuid.UUID
    body: str
    author_name: str | None = None
    created_at: datetime


class StatusHistoryOut(ORM):
    id: uuid.UUID
    from_status: FindingStatus | None
    to_status: FindingStatus
    reason: str | None
    changed_by_name: str | None = None
    changed_at: datetime


class FindingDetail(FindingBrief):
    assessment_id: uuid.UUID
    rule_version: str
    rule_name: str | None = None
    object_type: ObjectType
    object_guid: str
    description: str
    evidence: dict[str, Any]
    score_breakdown: dict[str, Any]
    recommendation: str
    fingerprint: str
    updated_at: datetime
    notes: list[FindingNoteOut] = []
    history: list[StatusHistoryOut] = []


class StatusChangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: FindingStatus
    reason: Annotated[str, StringConstraints(max_length=2000, strip_whitespace=True)] | None = None
    # Only for `accepted_risk`: last day the acceptance is valid (default: ACCEPTANCE_DEFAULT_DAYS from now).
    accepted_until: date | None = None


class NoteCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    body: Annotated[str, StringConstraints(min_length=1, max_length=5000, strip_whitespace=True)]


# ---------------------------------------------------------------- rules / audit / members
class RuleOut(ORM):
    rule_id: str
    version: str
    name: str
    category: RiskCategory
    default_severity: Severity
    description: str
    rationale: str
    parameters: dict[str, Any]
    enabled: bool


class AuditEventOut(ORM):
    id: uuid.UUID
    actor_email: str | None
    action: str
    outcome: str
    target_type: str | None
    target_id: str | None
    ip_address: str | None
    details: dict[str, Any]
    created_at: datetime


class MemberOut(BaseModel):
    membership_id: uuid.UUID
    user_id: uuid.UUID
    email: str
    full_name: str
    role: Role
    is_active: bool
    last_login_at: datetime | None
    created_at: datetime


class MemberCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    full_name: Annotated[str, StringConstraints(min_length=1, max_length=200, strip_whitespace=True)]
    role: Role
    initial_password: Annotated[str, StringConstraints(min_length=12, max_length=256)]


class MemberUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Role | None = None
    is_active: bool | None = None


class ExecutiveReport(BaseModel):
    generated_at: datetime
    tenant: str
    assessment: AssessmentOut
    totals: dict[str, int]
    findings_by_severity: list[CountBy]
    findings_by_category: list[CountBy]
    findings_by_rule: list[dict[str, Any]]
    top_findings: list[FindingBrief]
    key_messages: list[str]
    methodology: list[str]
    limitations: list[str]
    recommendations: list[str]
