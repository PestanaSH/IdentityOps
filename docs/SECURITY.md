# Security

IdentityOps holds a customer's Active Directory map: who is privileged, which accounts are dormant, and where the
gaps are. Treat every tenant's data as sensitive reconnaissance material. See `THREAT_MODEL.md` for the analysis;
this document lists the **implemented controls** and how each one is verified.

## Controls

| Area | Control | Where | Verified by |
|---|---|---|---|
| Password storage | Argon2id (argon2-cffi defaults: 64 MiB, t=3, p=4); transparent rehash; minimum 12 characters | `security/passwords.py` | `test_auth.py::test_password_is_hashed_with_argon2id` |
| Hashing DoS | At most 4 concurrent Argon2 verifications | `security/passwords.py` | review |
| User enumeration | Generic "Invalid credentials"; dummy-hash verification for unknown emails | `services/auth.py` | `test_invalid_credentials_are_generic_and_audited` |
| Brute force / lockout abuse | Failures throttled per **(account, source IP)** (5 per 15 min), so an attacker elsewhere cannot lock out the real user; per-IP limiter (20/min); account-level lockout as a backstop against distributed guessing (`LOGIN_MAX_FAILURES`, default 20 → 15 min) under a row lock; failed logins audited under each of the user's tenants | `services/auth.py`, `routers/auth.py` | `test_account_lockout…`, `test_failures_from_one_source_do_not_lock_out_other_sources`, `test_failed_login_is_visible_to_tenant_admin`, `test_concurrent_wrong_passwords_still_lock_the_account`, `test_ip_rate_limit` |
| Sessions | 256-bit random token in an `HttpOnly; SameSite=Strict` cookie (Strict also stops cross-site GET exports) (`Secure` when `COOKIE_SECURE=true`); SHA-256 stored server-side; 8 h absolute and 60 min idle; revoked on logout, deactivation and role change | `api/deps.py`, `services/auth.py` | `test_logout_revokes_session`, `test_expired_and_idle_sessions_rejected`, `test_member_lifecycle` |
| CSRF | Per-session double-submit token (`io_csrf` cookie, `X-CSRF-Token` header), compared in constant time with the stored hash | `api/deps.py` | `test_csrf_required_for_state_changes` |
| Authorization | Server-side `require_role` (viewer < analyst < admin); only admins can accept **or resolve** critical/high findings; denials audited | `api/deps.py`, `services/findings.py` | `test_authz.py`, `test_analyst_cannot_accept_critical_risk_but_admin_can`, `test_analyst_cannot_resolve_high_severity` |
| Tenant isolation | Tenant comes only from the session; every query filters `tenant_id`; cross-tenant ids → 404; carry-over fingerprints include the tenant | `services/scoping.py`, all routers | `test_tenant_isolation.py` (every by-id GET/PATCH/POST and every list filter) |
| Input validation | Pydantic with `extra="forbid"`, length and size caps, enum-validated filters, `page ≤ 10 000`, `page_size ≤ 200`, LIKE wildcards escaped | `schemas/*`, routers | `test_generator_and_contract.py`, `test_identity_explorer_filters`, `test_page_parameter_is_bounded` |
| Request size | 64 KB on every route except `/assessments/import` (`MAX_IMPORT_BYTES`, default 20 MB), enforced for Content-Length and chunked bodies | `main.py` | `test_small_body_limit…`, `test_chunked_body_over_limit_is_rejected`, `test_import_body_size_limit` |
| Import abuse | Admin only, **authenticated before the body is read or parsed** (cookieless requests get 401 before buffering); body parsed with `model_validate_json` off the event loop; processed as a **background job** (202): one in flight per tenant (advisory lock + `processing` marker, 409), at most `INGEST_WORKERS` per process (429), and a cooperative **time limit** (`INGEST_TIMEOUT_SECONDS`) after which the assessment fails and its partial data is rolled back; ≤ 1 M membership edges; nesting depth ≤ 32 and a bounded closure-work budget (crafted graphs fail the assessment with a safe message); memoised, cycle-safe traversal; synthetic data refused through import | `main.py`, `routers/assessments.py`, `detection/snapshot.py` | `test_unauthenticated_import_rejected_before_body_is_read`, `test_import_with_excessive_nesting_is_rejected`, `test_jobs_and_expiry.py` (409/429/stale/time limit), `test_excessive_nesting_depth_is_rejected`, `test_import_*` |
| Secrets in data | The contract allow-list rejects unknown attributes (e.g. `unicodePwd`); validation errors never echo input | `schemas/collection.py`, `main.py` | `test_contract_rejects_unknown_fields_such_as_secrets`, `test_import_validation_does_not_echo_input` |
| Error handling | Generic 500 with `request_id`; SQL parameters hidden from logs (`hide_parameters=True`) | `main.py`, `db.py` | review |
| HTTP headers | `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, a restrictive CSP on API responses | `main.py` | `test_security_headers_present` |
| CORS | Off by default (same-origin proxy); explicit allow-list only; `*` refused | `config.py` | `test_unsafe_settings_refused` |
| Exports | Generated in memory, `attachment` plus `no-store`; CSV formula-injection neutralised; PDF text XML-escaped; 10 exports/min per user; technical PDF capped at 2000 findings; every export audited | `services/reports.py`, `routers/reports.py` | `test_reports_export_and_are_audited`, `test_csv_formula_injection…`, `test_pdf_escapes_markup…`, `test_export_rate_limit` |
| Secrets management | All secrets come from the environment; no default credentials (the seed generates a random password if none is supplied); `.env` git-ignored | `config.py`, `cli.py` | review |
| Configuration guard | Startup fails in `production` if `COOKIE_SECURE=false` or demo mode is on; compose defaults to `COOKIE_SECURE=true` (local `.env` opts out explicitly); invalid `TRUSTED_PROXIES` CIDRs refused | `config.py`, `docker-compose.yml` | `test_unsafe_settings_refused` |
| Proxy trust | X-Forwarded-For honoured only when the TCP peer is in `TRUSTED_PROXIES` (compose: the frontend container's fixed IP); right-most entry used; uvicorn proxy-header rewriting disabled. See "Client IP attribution" | `api/deps.py`, `Dockerfile`, `docker-compose.yml` | `test_forwarded_for_uses_rightmost_entry` (trusted, untrusted and empty lists) |
| Risk acceptance validity | Every acceptance has an end date (default 90 days, max 365, `ACCEPTANCE_*_DAYS`); a maintenance sweep reopens lapsed acceptances with history and a `finding.acceptance_expired` audit event; carry-over ignores lapsed ones | `services/findings.py`, `services/maintenance.py` | `test_expired_acceptance_is_reopened_with_history_and_audit`, `test_carry_over_respects_expiry`, `test_acceptance_date_is_validated` |
| Accepted-risk carry-over | Carried over only if the finding's **material digest** (rule version + severity + rule-specific facts, e.g. the set of privileged groups) is unchanged; any privilege growth forces re-review | `detection/rules/*`, `services/ingestion.py` | `test_material_digest_changes_when_privilege_grows_at_same_severity`, `test_accepted_risk_not_carried_over_when_material_facts_change` |
| Containers | Non-root backend user, read-only root FS, `cap_drop: ALL`, `no-new-privileges`; ports bound to 127.0.0.1 | `Dockerfile`, `docker-compose.yml` | review |
| Dependencies | `uv.lock` / `package-lock.json`; `pip-audit` and `npm audit` | – | `pip-audit`: no known vulnerabilities (2026-12-17) |

## Audit events

`auth.login` (success/failure, with reason), `auth.logout`, `authz.denied`, `assessment.demo`, `assessment.import`
(success/failure with stats), `finding.status_changed`, `finding.note_added`, `finding.acceptance_expired` (system), `report.exported`,
`member.created`, `member.updated`. Each records the actor, IP, user agent and request id. Passwords and tokens are
never recorded. The API offers no update or delete for audit events.

## Handling Active Directory data

- Collection is read-only by contract. IdentityOps has no code path that writes to a directory.
- No credentials, hashes or secrets are accepted (allow-list) or stored.
- Demo data is synthetic (`.example` domains, fictitious names) and flagged everywhere (assessment, UI banner, report banner).
- Test fixtures use only generated synthetic data.

## Client IP attribution

Audit IPs and login throttles use the client IP. The chain is: client → (edge proxy) → Next.js frontend → backend.

- The backend trusts `X-Forwarded-For` only from `TRUSTED_PROXIES`, i.e. the frontend container.
- Next.js sets `X-Forwarded-For` to the TCP peer **only when the request does not already carry one**. Proxy code
  has no access to the socket address, so it cannot overwrite the header itself. This was verified live: a
  client-supplied `X-Forwarded-For: 9.9.9.9` sent straight to the frontend was recorded as `9.9.9.9`.
- **Deployment requirement:** put an edge reverse proxy or load balancer in front of the frontend that **overwrites**
  `X-Forwarded-For` with the real peer (nginx: `proxy_set_header X-Forwarded-For $remote_addr;`). Without one (the
  local compose setup, bound to 127.0.0.1), a client can choose its recorded IP.
- Stripping the header in the frontend proxy was tried and rejected: every user then appears as the frontend's IP,
  which turns the per-IP login limiter into one global bucket (a trivial login DoS).
- Even when the IP is spoofed, the account-level lockout still bounds online guessing.

## Before production (not done in the MVP)

1. Run behind TLS with `COOKIE_SECURE=true`, `ENVIRONMENT=production`, `DEMO_MODE_ENABLED=false`; consider the
   `__Host-` cookie prefix.
2. Add PostgreSQL Row-Level Security on `tenant_id`, plus separate migration and runtime DB roles (runtime gets no
   `UPDATE`/`DELETE` on `audit_events`).
3. Move the rate limiters to a shared store (e.g. Redis) and ingestion to a job queue.
4. Add MFA/SSO for IdentityOps users, password change and reset, and invite-based member onboarding (today the
   email-exists conflict reveals platform-wide accounts to tenant admins).
4a. Deploy an edge proxy that overwrites `X-Forwarded-For` (see "Client IP attribution").
5. Pin base images by digest; run migrations as a one-shot job rather than on every replica start.
6. Get an external penetration test.
