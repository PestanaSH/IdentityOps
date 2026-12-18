# Threat Model (MVP)

Method: STRIDE over the data flows below. Scope: the MVP as built (backend, frontend proxy, PostgreSQL, import contract).

## Assets
1. **AD inventory per tenant.** Account names, DNs, group memberships, privileged-account lists, and activity
   timestamps. This is reconnaissance gold: it tells an attacker exactly which accounts to target.
2. **Findings and analyst decisions.** These show where a customer is weak and which risks it accepted.
3. **Reports.** Portable copies of 1 and 2.
4. **IdentityOps credentials and sessions.**
5. **Audit trail.** Accountability for triage decisions.

## Trust boundaries & data flows

```
[Analyst browser] --HTTPS--> [Next.js proxy] --HTTP (internal network)--> [FastAPI] --> [PostgreSQL]
[Collector (customer network)] --file--> [Admin browser] --POST /assessments/import--> [FastAPI]
```

| # | Boundary | Crossing data |
|---|---|---|
| B1 | Internet → frontend/proxy | Credentials, session cookie, CSRF token, API requests |
| B2 | Proxy → backend | Same, plus X-Forwarded-For |
| B3 | Customer AD → collector → upload | Collection document (untrusted input) |
| B4 | Backend → browser downloads | PDF/CSV reports |

## Threats and mitigations

| Threat actor / scenario | STRIDE | Threat | Mitigations (implemented) | Residual risk / next steps |
|---|---|---|---|---|
| **Malicious tenant user** | E, I | Uses a viewer account to change finding status or manage members | Server-side `require_role` on every mutating route; denials audited (`authz.denied`); tests in `test_authz.py` | Low |
| | T | Rewrites history or hides an accepted risk | Status history and notes are append-only (no update/delete API); every change is audited with actor and IP | DB admins can still edit rows. Future: hash-chained audit log or external SIEM shipping |
| **Cross-tenant data access** | I | IDOR: requests another tenant's finding/identity/assessment by UUID, or passes `tenant_id` | Tenant comes only from the session; every query filters `tenant_id`; cross-tenant ids return 404; client tenant params ignored; tests in `test_tenant_isolation.py` cover every GET/PATCH/POST by id and all list filters | One missing predicate in future code would leak data. Next step: PostgreSQL Row-Level Security as defence in depth |
| | I | Accepted-risk carry-over pulls decisions from another tenant | Fingerprint includes `tenant_id`; carry-over query is tenant-scoped | Low |
| | E | An old acceptance silently covers new privilege (e.g. + Enterprise Admins at the same severity) | Carry-over requires an identical material digest (set of privileged groups, signals, etc.) | Low: acceptances expire (default 90 days) and reopen for review |
| | D | A crafted collection (deep nesting chain) burns CPU, memory and storage during ingestion | Nesting ≤ 32, closure-work budget, memoised traversal, per-tenant advisory lock, at most 2 ingestions per process, admin-only import authenticated before parsing | Low–medium: background jobs with a cooperative time limit; not a hard kill, and jobs are in-process |
| **Compromised collector / malicious import** | T, D | Oversized document, deep nesting, huge membership lists, cycles | Body limit (`MAX_IMPORT_BYTES`, also for chunked bodies), Pydantic size caps, cycle-safe BFS, recursive CTE depth limit (20), admin-only import | A synthetic-but-valid 20 MB document still costs CPU synchronously. Future: async worker and per-tenant quotas |
| | T, I | Smuggles extra attributes (e.g. password hashes) into the platform | `extra="forbid"` on every contract object; `collected_attributes` allow-list; tests prove `unicodePwd` is rejected and not echoed | Low |
| | T | Forges data to hide risk (e.g. marks admins disabled) | Out of scope for the MVP: data integrity depends on the collector | Future: signed collection documents and collector identity |
| | T | Uploads a synthetic dataset labelled as real, or the reverse | `synthetic=true` is only accepted through demo mode; reports and UI flag synthetic data | Low |
| **Unauthorized API requests** | S | Credential stuffing or brute force | Argon2id; per-account lockout (5 failures → 15 min); per-IP limiter (20/min); generic errors; timing equalised with a dummy hash; failures audited | Lockout lets an attacker lock a known account out (DoS). Per-IP limiter state is per process. Future: MFA, SSO, Redis limiter |
| | S | Session theft or replay | HttpOnly cookie; only SHA-256 of the token stored; 8 h absolute and 60 min idle expiry; logout and deactivation delete sessions; role change revokes sessions; `Secure` flag configurable (must be true over HTTPS) | Without HTTPS (local dev) cookies travel in clear text |
| | S, T | CSRF from a malicious site | SameSite=Strict plus a per-session double-submit token, compared against its stored hash; login accepts only `application/json` (no simple-request CSRF) | Exports are GETs without a token check; SameSite=Strict blocks cross-site triggering |
| **Sensitive identity data exposure** | I | Stack traces or validation errors leak data | Global handlers return generic messages with a request id; validation errors never echo input; docs disabled in production | Low |
| | I | XSS through AD attributes rendered in the UI | React auto-escaping, no `dangerouslySetInnerHTML`, CSP on API responses | Frontend CSP to be tightened for production |
| | I | Overly broad visibility inside a tenant | Roles; viewers are read-only | No row-level ACLs inside a tenant (all users see all of its findings) |
| **Report data leakage** | I | Reports cached or stored in shared locations | Generated in memory and streamed; `Cache-Control: no-store`; `Content-Disposition: attachment`; never written to disk; every export audited | Once downloaded, files are outside our control. PDF footer marks them CONFIDENTIAL |
| | T | CSV formula injection (CWE-1236) through AD values like `=HYPERLINK(...)` | Cells starting with `= + - @ TAB CR` are prefixed with `'` | Low |
| | T | Markup injection in PDF through AD values | Every string XML-escaped before `Paragraph` | Low |
| **Infrastructure** | I | Secrets in source or logs | All secrets come from the environment; `.env` is git-ignored; no default passwords (seed generates a random one); passwords never logged or audited | Use a secrets manager in production |
| | E | Container breakout or privilege | Backend runs as a non-root user; slim image; DB and API ports bound to 127.0.0.1 | Add read-only root FS and dropped capabilities in production |

## Out of scope / accepted for MVP
- Availability attacks beyond basic size and rate limits.
- Insider threat from IdentityOps operators with database access.
- Supply-chain attacks (mitigated only by lockfiles and `pip-audit` / `npm audit`).
