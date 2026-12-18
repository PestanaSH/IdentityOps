# Data Model & Data Dictionary

PostgreSQL 16, managed by Alembic (`backend/alembic/versions/`: `0001` initial schema, `0002` carry-over digest and per-membership last login, `0003` risk acceptance expiry). All primary keys are UUIDv4.
Enumerations are `VARCHAR + CHECK` constraints rather than native PG enums, which keeps migrations simple.
Timestamps are `timestamptz` (UTC).

## Entity overview

```
tenants ─┬─< memberships >── users ──< sessions
         ├─< assessments ─┬─< ad_identities ──< findings ─┬─< finding_notes
         │                ├─< ad_groups ──< ad_group_memberships          └─< finding_status_history
         │                ├─< ad_computers
         │                └─< ad_organizational_units
         └─< audit_events
detection_rules ──< findings
```

**Tenant scoping:** every business table carries `tenant_id` (FK → tenants, `ON DELETE CASCADE`), including child
tables such as `finding_notes`, which could otherwise inherit it through their parent. This allows a direct
`WHERE tenant_id = :ctx` predicate on every query, and a future move to PostgreSQL Row-Level Security without
needing joins.

**Snapshot model:** directory rows (`ad_*`) belong to exactly one `assessment`. Re-importing creates new rows and
never updates old ones.

## Tables

### Tenancy & access
| Table | Key columns | Notes |
|---|---|---|
| `tenants` | `id`, `name`, `slug` (unique) | A customer organisation |
| `users` | `email` (unique, lower-cased), `password_hash` (Argon2id), `is_active`, `failed_login_count`, `locked_until`, `last_login_at` | A person signing in to IdentityOps, not an AD account |
| `memberships` | `user_id`, `tenant_id`, `role` ∈ {admin, analyst, viewer}, `last_login_at`; unique(user_id, tenant_id) | Role and last login are per tenant (no cross-tenant activity leak) |
| `sessions` | `token_hash` (PK, SHA-256), `csrf_hash`, `user_id`, `tenant_id`, `expires_at`, `last_seen_at`, `ip_address`, `user_agent` | Raw tokens are never stored |

### Assessment & directory snapshot
| Table | Key columns | Notes |
|---|---|---|
| `assessments` | `environment_id` (AD DNS domain), `source` ∈ {demo, import}, `status` ∈ {processing, completed, failed}, `is_synthetic`, `collected_at`, `collector_name/version`, `contract_version`, `ruleset_version`, `scope` (jsonb), `collected_attributes` (jsonb), `stats` (jsonb), `created_by` | One collection = one immutable snapshot |
| `ad_identities` | `object_guid` (unique per assessment), `object_sid`, `distinguished_name`, `sam_account_name`, `user_principal_name`, `display_name`, `department`, `title`, `manager_dn`, `owner`, `ou_dn`, `description`, `enabled` (nullable = unknown), `admin_count`, `when_created`, `last_logon_at`, `password_last_set_at`, `account_expires_at`, **`attribute_status`** (jsonb), derived: `is_privileged`, `privileged_groups` (jsonb with nesting paths), `direct_group_count`, `effective_group_count` | AD user accounts |
| `ad_groups` | `object_guid`, `object_sid`, `name`, `group_scope`, `is_security`, derived: `is_privileged`, `privilege_tier` (tier0/operator), `privilege_reason`, `direct_member_count` | Includes groups that inherit privilege through nesting |
| `ad_group_memberships` | `group_id` (FK), `member_type` ∈ {user, group, computer}, `member_object_guid`, `member_dn`, `member_name` | Direct edges only. Nesting is resolved at ingestion and at query time (recursive CTE) |
| `ad_computers` | `name`, `dns_hostname`, `operating_system(_version)`, `enabled`, `last_logon_at`, `attribute_status` | Inventory only (no rules yet) |
| `ad_organizational_units` | `distinguished_name`, `name`, `parent_dn` | |

### Findings
| Table | Key columns | Notes |
|---|---|---|
| `detection_rules` | `rule_id` (PK, e.g. IO-AD-001), `version`, `name`, `category`, `default_severity`, `description`, `rationale`, `parameters` | Synchronised from code |
| `findings` | `tenant_id`, `assessment_id`, `rule_id` (FK), `rule_version`, `identity_id` (FK, nullable for future non-user objects), `object_type`, `object_guid`, `object_label`, `category`, `severity`, `confidence`, `score`, `title`, `description`, `evidence` (jsonb), `score_breakdown` (jsonb), `recommendation`, `status`, **`fingerprint`**, **`material_digest`**, `accepted_until`, `detected_at`, `updated_at` | `fingerprint = sha256(tenant:environment:rule:object_guid)`, used for "new" findings and accepted-risk carry-over. `material_digest = sha256(rule_version, severity, rule facts)`: carry-over requires it to match. `accepted_until`: instant an acceptance lapses (set only while `accepted_risk`) |
| `finding_status_history` | `from_status`, `to_status`, `reason`, `changed_by` (NULL = system), `changed_at` | Append-only |
| `finding_notes` | `author_id`, `body` (≤ 5000 chars), `created_at` | Append-only (no edit/delete API) |
| `audit_events` | `tenant_id`, `actor_user_id`, `actor_email`, `action`, `outcome` ∈ {success, failure, denied}, `target_type/id`, `ip_address`, `user_agent`, `request_id`, `details` (jsonb) | Append-only. See SECURITY.md for the event list |

## Attribute provenance (`attribute_status`)

| State | Meaning | Example |
|---|---|---|
| `present` | collected and has a value | `department = "Finance"` |
| `empty` | collected and empty in the directory | `manager` not set |
| `never` | collected; the directory's "never" sentinel | `accountExpires = 0`; no `lastLogonTimestamp` |
| `not_collected` | the collector did not request it, so the value is **unknown** | `description` in demo mode |

`enabled = NULL` means unknown, which is different from `false`. Rules that need `enabled` treat unknown as
"do not assert".

## Indexes
- `(tenant_id, assessment_id)` on every snapshot table, plus `(tenant_id, assessment_id, object_guid)` unique on
  identities, groups and computers.
- `ad_identities (tenant_id, assessment_id, lower(sam_account_name))` and `(…, department)`.
- `ad_group_memberships (tenant_id, assessment_id, group_id)` and `(…, member_object_guid)` for the closure CTE.
- `findings (tenant_id, assessment_id, status, severity)`, `(tenant_id, identity_id)`, `(tenant_id, fingerprint)`.
- `audit_events (tenant_id, created_at)`, `assessments (tenant_id, created_at)`, `sessions (expires_at)`.

## Data retention (MVP)
There are no automatic purges. Deleting a tenant cascades to all of its data. Retention policy is listed in
KNOWN_LIMITATIONS.md.
