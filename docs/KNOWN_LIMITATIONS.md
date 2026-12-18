# Known Limitations

This is an MVP intended for demonstration and design-partner validation. **It is not production-ready**: see the
"Before production" list in `SECURITY.md`.

## Collection
- **No real Active Directory collection has been implemented or tested.** The Windows collector
  (`collector/windows/Invoke-IdentityOpsCollector.ps1`) is a stub that refuses to run. Real data can only enter
  through `POST /assessments/import` with a hand-produced contract-v1 document.
- No collector identity, API tokens or signed documents: the platform trusts whatever an admin uploads.
- Partial-collection errors cannot be expressed in contract v1.
- `owner` has no standard AD attribute. Its mapping (an extensionAttribute or a CMDB join) is per customer.

## Detection
- Eight rules cover user accounts only. Computers are inventoried but not assessed (e.g. stale computer
  accounts or unsupported operating systems).
- Privilege is computed from well-known group membership only. It does **not** cover ACL/delegation rights, GPO
  rights, AdminSDHolder, Kerberos delegation, SID history, AD CS templates or attack paths.
- `lastLogonTimestamp` has up to about 14 days of replication lag. Thresholds are global defaults, with no per-tenant
  tuning or suppressions yet.
- The excessive-membership thresholds are heuristics.
- Severity and score are a transparent prioritisation aid, not a certified metric.

## Product
- Findings are per assessment. "Resolved" is an analyst assertion: if the condition persists, the next
  assessment raises a new open finding. Only *Accepted Risk* is carried over, and only while the finding's material digest
  (rule version, severity and the rule-specific facts, e.g. the exact set of privileged groups) is unchanged.
  Acceptances expire (default 90 days, max 365); the sweep runs every 15 minutes, so a lapsed acceptance can stay
  visible as accepted for up to that long.
- No finding assignment or owner field, no SLA tracking, no bulk actions, and no notifications.
- There are no in-tenant data permissions: every member sees all of the tenant's data.
- Reports are generated synchronously. The technical PDF is capped at 2000 findings (the CSV has all of them).
- There is no UI to upload an import; it is API-only. Assessments cannot be deleted through the API.
- The dashboard's "recently detected" list always uses the latest assessment.
- Dashboard counts (by severity, category, top findings) cover **open** findings only (`open`, `under_investigation`).
- Group nesting deeper than 32 levels is rejected at import. Real directories rarely exceed about 10.

## Platform & security
- Rate limiters are in-process. Multiple backend replicas need a shared store.
- Ingestion jobs run in an **in-process** thread pool. A restart loses in-flight work: the assessment is marked
  failed ("interrupted") after twice the time limit, and the admin must run it again. The time limit is
  cooperative (checked between processing steps), not a hard kill. A durable queue with a separate worker
  process is the next step.
- The import document is held in memory until its job finishes (bounded by `MAX_IMPORT_BYTES` x `INGEST_WORKERS`).
- No MFA, SSO, password change/reset, or email verification for IdentityOps users. Admins set initial passwords.
- Creating a member whose email exists on the platform returns 409, which reveals the address exists in another tenant.
- An attacker who knows an email can still trigger the account-level backstop lockout. That needs 20 failures from
  several source IPs within the window. Failures from one source only throttle that (account, IP) pair.
- When the frontend is exposed without an edge proxy that overwrites `X-Forwarded-For`, clients can choose the IP
  recorded in audit events and used by the throttles. See `SECURITY.md`, "Client IP attribution".
- `SameSite=Strict` cookies mean that following a link into IdentityOps from another site (e.g. an email) shows
  the login page until the next same-site navigation.
- Report exports are GET requests. SameSite=Strict prevents cross-site triggering; there is no CSRF token check
  on them.
- Tenant isolation is enforced in application code. PostgreSQL RLS is not yet enabled.
- The application connects to the database as the owner role, so the audit log is append-only by API, not by
  database privilege.
- No data-retention or purge policy, and no backup configuration.

## Frontend & quality
- No browser end-to-end test suite (Playwright). Coverage comes from Vitest unit tests, the backend API tests and
  `scripts/smoke.sh` against the running stack.
- The frontend CSP allows `'unsafe-inline'` for styles and scripts (Next.js hydration). A nonce-based CSP is a
  follow-up.
- Some evidence/details objects are typed as free-form JSON in the OpenAPI document (the error envelope and
  401/403/404/409/413/422/429 responses are declared).
- Migrations run on container start (fine for one replica, racy for many).
- Base images are pinned by tag, not by digest.
