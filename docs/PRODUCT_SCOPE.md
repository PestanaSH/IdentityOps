# Product Scope — IdentityOps MVP

> Identify, prioritize and monitor identity-related risks in corporate Active Directory environments through
> an accessible security assessment platform.

## Target users

- **IT infrastructure teams** that own Active Directory hygiene.
- **Security analysts** who triage identity risk.
- **Security / IT managers** who need an executive view and an exportable report.

## In scope (MVP)

| Module | Scope |
|---|---|
| A. Auth & tenancy | Email + password login, server-side sessions, logout, roles (Administrator, Security Analyst, Viewer), tenant-scoped data, member management |
| B. AD inventory | Ingest normalized users, groups, computers, OUs, memberships, and collection metadata. Each import is an immutable **assessment snapshot** |
| C. Detection engine | 8 explainable rules with evidence, severity, confidence, rule version, and status |
| D. Dashboard | Backend-computed KPIs, severity/category distribution, recent findings, trend across assessments |
| E. Identity Explorer | Search and filter (status, department, OU, privileged), identity detail with groups, findings, and attribute provenance |
| F. Findings management | List/filter, detail, evidence, status workflow, analyst notes, status history, audit trail |
| G. Reporting | Executive summary (screen + PDF), technical report (PDF), findings CSV export |
| Collection | **Demo mode** (synthetic data through the same ingestion pipeline), JSON import contract, and an unvalidated Windows collector stub |

## Explicitly out of scope

- Any **write** to Active Directory: no remediation, disabling, or group changes. IdentityOps is read-only by design.
- IGA capabilities: access requests, certifications/campaigns, joiner-mover-leaver workflows.
- PAM capabilities: vaulting, session brokering, just-in-time elevation.
- Collection of passwords, hashes, Kerberos keys, LAPS secrets, or any authentication secret.
- Offensive techniques: ACL abuse-path computation, Kerberoasting checks that request tickets, credential testing.
- Entra ID / Azure AD, and other directories.
- SSO/SAML/OIDC login to IdentityOps itself (password login only for the MVP).
- Scheduled or continuous collection. Assessments are point-in-time imports.

## Product principles

1. **Evidence over verdicts.** Every finding shows the raw attribute values that triggered it. A finding is an
   item to investigate, not a conclusion that an account is compromised.
2. **Unknown is not false.** When the collector did not provide an attribute, rules that depend on it do not fire.
   The UI shows the attribute as *not collected*.
3. **Explainable prioritisation.** Severity and score come from documented rule conditions and weights. They are
   not presented as an industry-certified metric.
4. **Tenant isolation is non-negotiable.** No endpoint accepts a tenant identifier from the client.
