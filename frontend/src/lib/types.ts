/**
 * Types mirrored from docs/contracts/openapi.json (IdentityOps API v1).
 * Keep in sync with the contract; the backend is the source of truth.
 * Fields typed as free-form objects in the contract (evidence, score_breakdown,
 * stats, ...) get a narrower "known shape" here where the live API is stable,
 * but every consumer must still tolerate missing keys.
 */

export const SEVERITIES = ["critical", "high", "medium", "low", "informational"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const CONFIDENCES = ["high", "medium", "low"] as const;
export type Confidence = (typeof CONFIDENCES)[number];

export const FINDING_STATUSES = ["open", "under_investigation", "accepted_risk", "resolved"] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const RISK_CATEGORIES = [
  "account_hygiene",
  "privileged_access",
  "governance",
  "access_sprawl",
  "data_quality",
] as const;
export type RiskCategory = (typeof RISK_CATEGORIES)[number];

export const ROLES = ["admin", "analyst", "viewer"] as const;
export type Role = (typeof ROLES)[number];

export type ObjectType = "user" | "group" | "computer";
export type AssessmentSource = "demo" | "import";
export type AssessmentStatus = "processing" | "completed" | "failed";
export type IdentityStatusFilter = "enabled" | "disabled" | "unknown";
export type AttributeState = "present" | "empty" | "never" | "not_collected";

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface CountBy {
  key: string;
  count: number;
}

// ---- auth -----------------------------------------------------------------

export interface LoginRequest {
  email: string;
  password: string;
  tenant_slug?: string | null;
}

export interface TenantOut {
  id: string;
  name: string;
  slug: string;
}

export interface MeResponse {
  user_id: string;
  email: string;
  full_name: string;
  role: Role;
  tenant: TenantOut;
  session_expires_at: string;
}

// ---- assessments ----------------------------------------------------------

export interface AssessmentStats {
  users?: number;
  groups?: number;
  computers?: number;
  findings?: number;
  membership_edges?: number;
  organizational_units?: number;
  unresolved_members?: number;
  duplicate_objects_skipped?: number;
  accepted_risk_carried_over?: number;
  findings_by_severity?: Partial<Record<Severity, number>>;
  [key: string]: unknown;
}

export interface AssessmentOut {
  id: string;
  name: string;
  environment_id: string;
  source: AssessmentSource;
  status: AssessmentStatus;
  is_synthetic: boolean;
  collected_at: string;
  collector_name: string;
  collector_version: string;
  contract_version: string;
  ruleset_version: string | null;
  scope: Record<string, unknown>;
  collected_attributes: unknown[];
  stats: AssessmentStats;
  error_message: string | null;
  created_at: string;
  completed_at: string | null;
}

/** GET /assessments/latest: what dashboards show, plus any in-flight or newer failed run. */
export interface LatestAssessments {
  completed: AssessmentOut | null;
  in_progress: AssessmentOut | null;
  last_failed: AssessmentOut | null;
}

export interface DemoAssessmentRequest {
  name?: string;
}

// ---- dashboard --------------------------------------------------------------

export interface TrendPoint {
  assessment_id: string;
  assessment_name: string;
  collected_at: string;
  total_findings: number;
  by_severity: Partial<Record<Severity, number>>;
}

export interface FindingBrief {
  id: string;
  rule_id: string;
  title: string;
  object_label: string;
  identity_id: string | null;
  category: RiskCategory;
  severity: Severity;
  confidence: Confidence;
  score: number;
  status: FindingStatus;
  /** Instant an accepted risk lapses (UTC); null unless status is accepted_risk. */
  accepted_until?: string | null;
  detected_at: string;
}

export interface DashboardSummary {
  assessment: AssessmentOut | null;
  total_identities: number;
  enabled_identities: number;
  disabled_identities: number;
  unknown_status_identities: number;
  privileged_identities: number;
  total_groups: number;
  total_computers: number;
  open_findings: number;
  findings_by_severity: CountBy[];
  findings_by_category: CountBy[];
  findings_by_status: CountBy[];
  top_findings: FindingBrief[];
  recent_findings: FindingBrief[];
  trend: TrendPoint[];
}

// ---- identities -------------------------------------------------------------

export interface IdentityListItem {
  id: string;
  sam_account_name: string;
  display_name: string | null;
  user_principal_name: string | null;
  department: string | null;
  title: string | null;
  ou_dn: string | null;
  enabled: boolean | null;
  is_privileged: boolean;
  last_logon_at: string | null;
  direct_group_count: number;
  open_findings?: number;
  max_severity?: Severity | null;
}

export interface FacetsOut {
  departments: CountBy[];
  organizational_units: CountBy[];
}

export interface GroupRef {
  id: string;
  name: string;
  is_privileged: boolean;
  privilege_tier: string | null;
  via: string;
}

/** Element of IdentityDetail.privileged_groups (untyped in the contract). */
export interface PrivilegedGroupPath {
  name?: string;
  via?: string;
  path?: string[];
  tier?: string;
  group_guid?: string;
  matched_by?: string;
  [key: string]: unknown;
}

export interface IdentityDetail {
  id: string;
  assessment_id: string;
  object_guid: string;
  object_sid: string | null;
  distinguished_name: string;
  sam_account_name: string;
  user_principal_name: string | null;
  display_name: string | null;
  department: string | null;
  title: string | null;
  manager_dn: string | null;
  manager_id?: string | null;
  manager_name?: string | null;
  owner: string | null;
  ou_dn: string | null;
  description: string | null;
  enabled: boolean | null;
  admin_count: boolean | null;
  when_created: string | null;
  last_logon_at: string | null;
  password_last_set_at: string | null;
  account_expires_at: string | null;
  attribute_status: Record<string, AttributeState | string>;
  is_privileged: boolean;
  privileged_groups: PrivilegedGroupPath[];
  direct_group_count: number;
  effective_group_count: number;
  groups?: GroupRef[];
  findings?: FindingBrief[];
}

// ---- groups -----------------------------------------------------------------

export interface GroupListItem {
  id: string;
  name: string;
  sam_account_name: string;
  description: string | null;
  group_scope: string | null;
  is_security: boolean | null;
  is_privileged: boolean;
  privilege_tier: string | null;
  privilege_reason: string | null;
  direct_member_count: number;
  ou_dn: string | null;
}

export interface GroupMemberOut {
  member_type: ObjectType;
  member_dn: string;
  member_name: string | null;
  identity_id?: string | null;
  group_id?: string | null;
  enabled?: boolean | null;
}

export interface GroupDetail extends GroupListItem {
  distinguished_name: string;
  object_sid: string | null;
  members?: GroupMemberOut[];
  member_of?: GroupRef[];
}

// ---- findings ---------------------------------------------------------------

export interface FindingNoteOut {
  id: string;
  body: string;
  author_name?: string | null;
  created_at: string;
}

export interface StatusHistoryOut {
  id: string;
  from_status: FindingStatus | null;
  to_status: FindingStatus;
  reason: string | null;
  changed_by_name?: string | null;
  changed_at: string;
}

export interface ScoreAdjustment {
  levels?: number;
  reason?: string;
  [key: string]: unknown;
}

/** Known shape of FindingDetail.score_breakdown (untyped in the contract). */
export interface ScoreBreakdown {
  score?: number;
  formula?: string;
  confidence?: Confidence | string;
  adjustments?: ScoreAdjustment[];
  base_severity?: Severity | string;
  final_severity?: Severity | string;
  severity_weight?: number;
  confidence_factor?: number;
  [key: string]: unknown;
}

export interface FindingDetail extends FindingBrief {
  assessment_id: string;
  rule_version: string;
  rule_name?: string | null;
  object_type: ObjectType;
  object_guid: string;
  description: string;
  evidence: Record<string, unknown>;
  score_breakdown: ScoreBreakdown;
  recommendation: string;
  fingerprint: string;
  updated_at: string;
  notes?: FindingNoteOut[];
  history?: StatusHistoryOut[];
}

export interface StatusChangeRequest {
  status: FindingStatus;
  reason?: string | null;
  /** Only for accepted_risk: last valid day (YYYY-MM-DD). Server default: 90 days. */
  accepted_until?: string | null;
}

export interface NoteCreateRequest {
  body: string;
}

// ---- rules / reports / admin -----------------------------------------------

export interface RuleOut {
  rule_id: string;
  version: string;
  name: string;
  category: RiskCategory;
  default_severity: Severity;
  description: string;
  rationale: string;
  parameters: Record<string, unknown>;
  enabled: boolean;
}

export interface FindingsByRuleRow {
  rule_id?: string;
  name?: string;
  count?: number;
  [key: string]: unknown;
}

export interface ExecutiveReport {
  generated_at: string;
  tenant: string;
  assessment: AssessmentOut;
  totals: Record<string, number>;
  findings_by_severity: CountBy[];
  findings_by_category: CountBy[];
  findings_by_rule: FindingsByRuleRow[];
  top_findings: FindingBrief[];
  key_messages: string[];
  methodology: string[];
  limitations: string[];
  recommendations: string[];
}

export interface AuditEventOut {
  id: string;
  actor_email: string | null;
  action: string;
  outcome: string;
  target_type: string | null;
  target_id: string | null;
  ip_address: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface MemberOut {
  membership_id: string;
  user_id: string;
  email: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface MemberCreateRequest {
  email: string;
  full_name: string;
  role: Role;
  initial_password: string;
}

export interface MemberUpdateRequest {
  role?: Role | null;
  is_active?: boolean | null;
}

// ---- errors -----------------------------------------------------------------

export interface ErrorEnvelope {
  error: {
    code: string;
    message: string;
    request_id?: string;
    details?: unknown;
  };
}
