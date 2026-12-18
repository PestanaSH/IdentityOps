# MVP Handover

Date: 2026-12-18 (v0.2) · Ruleset `2026.12.1` · Schema migration head `0003`

## 1. State in one paragraph

IdentityOps runs locally end to end with Docker Compose: login, then the dashboard, Identity Explorer, the findings
workflow and the reports, all on **synthetic** demo data served by a real backend. The detection engine (8 rules),
tenant isolation, RBAC, CSRF, auditing and exports are implemented and covered by automated tests. **Real Active
Directory collection is not implemented.** The collector is a contract (JSON Schema) plus a PowerShell design stub
that refuses to run. The product is **not production-ready**: the "Before production" list in `SECURITY.md` is
open.

## 2. What was verified, and how

| Gate | Result (2026-12-17) |
|---|---|
| Backend tests (`uv run pytest`) | 173 passed against PostgreSQL 16: rules, generator/contract, API workflows, tenant isolation, authz, security hardening |
| Backend coverage | 93% |
| Static analysis | `ruff check` clean, `ruff format` clean, `mypy --strict` clean (53 files) |
| Dependencies | `pip-audit`: no known vulnerabilities; `npm audit --omit=dev`: 0 |
| Frontend | `tsc` OK, ESLint OK, Vitest 55/55, `next build` OK (11 routes) |
| CI | `.github/workflows/ci.yml` runs on every PR and push to `main`: backend (ruff, mypy strict, pytest against PostgreSQL 16 with coverage ≥ 85%, pip-audit), frontend (tsc, ESLint, Vitest, `next build`, npm audit), container image build. Actions pinned by commit SHA; read-only token |
| Full stack | `docker compose up --build`: all 3 services healthy; migrations up to 0003 applied on start |
| End-to-end | `scripts/smoke.sh` through the frontend proxy: 15/15 checks; async 202 → completed verified live |
| Security reviews | AppSec review (ASVS/Top 10) and an offensive "cross-issue" hunt. Every finding was fixed or recorded as a limitation (section 4) |

**Not verified:**
- Real AD collection.
- Browser E2E automation (no Playwright suite).
- Multi-replica deployment.
- TLS deployment.
- Load and performance beyond synthetic tenants of about 250 identities.
- External penetration test.

## 3. Where to start reading

1. `README.md`, then `docs/LOCAL_SETUP.md` (run it).
2. `docs/ARCHITECTURE.md`: decisions D1–D7.
3. `backend/app/detection/`: the pure engine (`snapshot.py` → `rules/*` → `engine.py`). `docs/DETECTION_RULES.md`
   gives the logic, the false-positive notes and the tests for each rule.
4. `backend/app/services/ingestion.py`: normalise → persist → detect → carry over.
5. `backend/app/api/deps.py`: session, CSRF, tenant context, roles.
6. `docs/SECURITY.md` and `docs/THREAT_MODEL.md`.

## 4. Security review outcomes

| Source | Issue | Outcome |
|---|---|---|
| AppSec | Lockout race; XFF trust; body-size and Argon2 DoS; production config guard; export abuse; ingest abuse; SQL params in logs; acceptance of critical risk by analysts; last-admin race; unbounded paging | **Fixed** with tests |
| Vuln hunt | Crafted nesting graph → cubic CPU, storage blow-up and a global ingest lock blocking all tenants | **Fixed**: depth cap of 32, work budget, memoised traversal, per-tenant advisory lock, 2 ingestion slots per process, `sync_rules` no longer locks rows during ingestion |
| Vuln hunt | Import body buffered and parsed before auth | **Fixed**: cookieless requests rejected before buffering; JSON parsed only after the Admin dependency |
| Vuln hunt | Accepted risk silently covering new privilege at the same severity | **Fixed**: `material_digest` gate on carry-over (migration 0002) |
| Vuln hunt | Targeted lockout DoS | **Mitigated**: per (account, IP) throttle; account lockout is now a 20-failure backstop; failures audited under the user's tenants |
| Vuln hunt | Analysts resolving critical/high findings (bypassing the acceptance gate) | **Fixed**: admin-only |
| Vuln hunt | Global `last_login_at` leaked across tenants | **Fixed**: per-membership value |
| Vuln hunt | Cross-site GET exports | **Mitigated**: `SameSite=Strict` |
| Vuln hunt | XFF trusted from any peer | **Fixed in the backend**: `TRUSTED_PROXIES` CIDRs. **Residual**: Next.js keeps a client-supplied XFF, so production needs an edge proxy that overwrites it (verified live; see `SECURITY.md`) |
| Vuln hunt | Closure CTE depth (20) ≠ ingest depth (unbounded) | **Fixed**: both use `MAX_NESTING_DEPTH` |
| Vuln hunt | Compose defaults insecure | **Changed**: compose defaults to `COOKIE_SECURE=true`; local `.env` opts out |
| Both | Email-exists 409 on member creation; no MFA or password reset; no RLS; DB owner role; migrations on start; images pinned by tag | **Open**, listed in `KNOWN_LIMITATIONS.md` |

## 5. Recommended next steps (in order)

1. **Real collector, read-only** (`collector/README.md`): LDAP/ADWS with an attribute allow-list, a signed
   authorisation reference, collector identity and tokens, and signed documents. Test it against a lab domain
   before any customer.
2. **Durable job queue**: ingestion already runs as background jobs (202 + polling, time limit, per-tenant
   exclusivity), but in-process. Move it to a separate worker process with a persistent queue and a hard timeout.
3. **Production hardening**: TLS with an edge proxy that overwrites XFF; PostgreSQL RLS plus split DB roles;
   Redis-backed limiters; one-shot migrations; images pinned by digest; backups and retention.
4. **Identity security for IdentityOps users**: MFA/SSO, password change and reset, invite-based onboarding.
5. **Product**: finding owners and SLAs, expiry notifications, per-tenant rule thresholds and suppressions,
   computer-account rules, a Playwright E2E suite, a nonce-based CSP. (Done in v0.2: background ingestion,
   latest-assessment endpoint, accepted-risk expiry, OpenAPI error schemas.)
6. External penetration test before the first real customer.

## 6. Operational notes

- The demo password lives only in `.env` (`SEED_DEMO_PASSWORD`); it is never written to the repo or the logs.
- The smoke test mutates demo data (one finding status change and one note). Use `docker compose down -v` and re-seed
  for a pristine demo.
- No git commits have been made. The repository has a remote configured but nothing is pushed.
