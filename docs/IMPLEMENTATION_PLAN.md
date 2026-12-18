# Implementation Plan

## Team and ownership (file boundaries)

| Role | Owns | Mode |
|---|---|---|
| Lead Architect (orchestrator) | `docs/ARCHITECTURE.md`, contracts, `docker-compose.yml`, final integration | Main session |
| Backend Engineer | `backend/app/{api,models,schemas,services,security}`, `backend/alembic` | Main session (contract-critical, done first) |
| AD Security Engineer | `backend/app/detection`, `backend/app/demo`, `collector/`, `docs/DETECTION_RULES.md` | Main session |
| Frontend Engineer | `frontend/**` | Subagent, builds against the **running** API and its OpenAPI schema |
| QA Engineer | `backend/tests/**` and the end-to-end smoke script | Main session plus `backend-reviewer` subagent |
| AppSec Engineer | `docs/SECURITY.md`, `docs/THREAT_MODEL.md`, review findings | `appsec-reviewer` + `vuln-hunter` subagents (read-only review); fixes applied by the lead |
| Documentation Engineer | `README.md`, remaining `docs/*` | Main session at handover |

**Why the backend is not parallelised:** the database schema, API contract, and detection engine are tightly
coupled, and they form the contract every other role consumes. Splitting them across agents would create
merge conflicts and contract drift. Parallel work starts once the contract exists and the API runs.

## Phases

1. **Discovery & planning.** Discovery, scope, and plan docs.
2. **Architecture & contracts.** `ARCHITECTURE.md`, data model, import contract (`collector/contract`), API v1.
3. **Database & backend.** Models, Alembic migration, auth/sessions/CSRF, tenant context, routers.
4. **Detection engine & synthetic data.** Pure-Python rules over an in-memory snapshot, plus a deterministic
   synthetic generator that drives the same ingestion pipeline as real imports.
5. **Frontend** (parallel with 7 and 8). Next.js app against `/api/v1`.
6. **Integration.** Docker Compose full stack and an end-to-end smoke test.
7. **Security review.** AppSec and vuln-hunter reviews, then fixes.
8. **Testing & fixes.** Lint, format, type check, unit and integration tests, frontend type check and build.
9. **Documentation & handover.**

## Quality gates (from the brief)

| # | Gate | Verified by |
|---|---|---|
| 1 | App starts | `docker compose up`, `/api/v1/health/ready` |
| 2 | Migrations run | `alembic upgrade head` (in container entrypoint and test setup) |
| 3 | Demo dataset loads | `python -m app.cli seed-demo` and `POST /assessments/demo` test |
| 4 | Auth works | `tests/api/test_auth.py` |
| 5 | Tenant isolation | `tests/api/test_tenant_isolation.py` |
| 6 | Rules produce expected findings | `tests/detection/test_rules.py` (one positive + negative per rule), `tests/demo/test_generator.py` |
| 7 | Dashboard uses backend data | `tests/api/test_dashboard.py` + frontend has no hard-coded metrics |
| 8 | Identity Explorer | `tests/api/test_identities.py` |
| 9 | Findings investigation | `tests/api/test_findings.py` |
| 10 | Reports export | `tests/api/test_reports.py` |
| 11 | Unauthorised access rejected | `tests/api/test_authz.py` |
| 12 | Critical workflows | all of the above + `scripts/smoke.sh` |
