# Architecture

## 1. System overview

```
 Browser ──HTTPS──▶ Next.js (frontend, :3000)
                     │  same-origin rewrite  /api/*  ──▶  FastAPI (backend, :8000)  ──▶ PostgreSQL 16
                     │                                        │
                     │                                        ├─ app.api        (routers, deps: session → TenantContext)
                     │                                        ├─ app.services   (ingestion, findings, reports, audit)
                     │                                        ├─ app.detection  (pure rule engine, no I/O)
                     │                                        └─ app.demo       (synthetic AD generator)
                     │
 Windows collector (future) ──JSON contract v1──▶ POST /api/v1/assessments/import
```

**Style:** a modular monolith. There is one deployable backend, one frontend, and one database. Modules talk through
plain Python function calls, with no internal HTTP and no message bus. That is enough for an MVP: assessments are
point-in-time imports of at most tens of thousands of objects, and each one is processed synchronously within a request.

## 2. Key decisions

### D1. Same-origin BFF rewrite + server-side sessions (instead of JWT in the browser)
The Next.js server rewrites `/api/*` to the backend, so the browser sees one origin. That allows:
- an `HttpOnly; SameSite=Strict` session cookie (`io_session`) holding a random 256-bit token. Only its SHA-256
  hash is stored in `sessions`, so a database leak does not yield usable sessions;
- instant revocation (logout, member deactivation) by deleting the row. JWTs would need a deny-list;
- CORS closed by default (`CORS_ORIGINS` empty).
- CSRF defence: a double-submit token. `io_csrf` is a readable cookie, and the client echoes it in the `X-CSRF-Token`
  header on every state-changing request. The server compares it with the hash stored on the session.

### D2. Tenant comes only from the session
`get_tenant_context()` resolves `session → (user, tenant, role)`. No endpoint accepts `tenant_id`. Every query
on business tables is written as `select(Model).where(Model.tenant_id == ctx.tenant_id, ...)` through helpers
in `app/services/scoping.py`. A cross-tenant object id returns **404**, never 403, so the API does not reveal
that the id exists elsewhere.

### D3. Assessment = immutable snapshot
Each import (demo or real) creates an `assessment` row and its own copy of identities, groups, computers, OUs
and memberships. Benefits: findings always reference the exact evidence state they were computed from, trends
are a simple aggregate over assessments, and re-imports never mutate history. The cost is storage duplication,
which is acceptable at MVP scale. Findings carry a stable `fingerprint` (`rule_id` + object GUID), so a later
assessment can carry over an *Accepted Risk* decision. Carry-over also requires an unchanged `material_digest`
(rule version, severity and rule-specific facts such as the set of privileged groups), so a decision is never
silently stretched to cover new exposure.

### D4. Detection engine is pure and I/O-free
`app.detection` works on an in-memory `DirectorySnapshot` of dataclasses and an injected `now`. Each rule is a
class with `rule_id`, `version`, `category`, and `evaluate(snapshot) -> list[FindingDraft]`. Persistence
happens in `app.services.ingestion`. This makes each rule unit-testable with tiny hand-built snapshots, keeps
the scoring deterministic, and lets the engine run later inside a worker or the collector unchanged.

### D5. Demo mode uses the real ingestion path
The synthetic generator emits a **collection document in the same JSON contract** a real collector would send.
It is then passed through the same validation → normalisation → detection → persistence pipeline, and the
assessment is flagged `is_synthetic = true` / `source = demo`. Demo mode is therefore a full test of the
production path, not a mocked one.

### D6. Explicit attribute provenance
For each identity, `attribute_status` records one of `present | empty | never | not_collected` per attribute.
Rules check status before they use a value, so missing data never produces a finding by accident.

### D7. Synchronous SQLAlchemy 2.0
Sync sessions are simpler to reason about and to test. FastAPI runs sync endpoints in a thread pool. Async
can be adopted later if I/O-bound fan-out appears, for example when calling external APIs.

### D8. Background ingestion with an in-process worker pool
`POST /assessments/{demo,import}` validates the document, registers the assessment as `processing` and returns
**202** with a `Location` header. A worker thread (`services/jobs.py`) runs normalise → persist → detect →
carry-over in its own transaction under a cooperative deadline (`detection/limits.py`, checked between rules,
insert chunks and graph-traversal work). It then commits `completed`, or rolls back and records `failed` with a
safe message; both outcomes are audited. The `processing` row is the per-tenant in-flight marker (taken under an
advisory lock). Dashboards keep reading the latest **completed** assessment. `GET /assessments/latest` exposes
completed, in-progress and newer-failed runs, and the UI polls it.

*Why not a queue (Celery/RQ/arq) now?* It would add a broker, a second deployable and operational surface for an
MVP with a handful of tenants. The service boundary (`submit` / `_work`) is the seam where a durable queue
plugs in later. *Trade-off:* in-flight work is lost on restart; such rows are failed as stale.

### D9. Maintenance sweep
A daemon thread (`services/maintenance.py`, every `MAINTENANCE_INTERVAL_SECONDS`, also run at startup and via
`python -m app.cli maintenance`) fails stale jobs and reopens lapsed risk acceptances. Every step is idempotent
and uses `FOR UPDATE SKIP LOCKED`, so running it on several replicas is safe.

## 3. Module map (backend)

| Module | Responsibility |
|---|---|
| `app/config.py` | Settings from environment (`pydantic-settings`); no secrets in code |
| `app/db.py` | Engine, session factory, `get_db` dependency |
| `app/models/*` | SQLAlchemy models (tenancy, directory, findings, audit) |
| `app/schemas/*` | Pydantic request/response models, incl. the import contract |
| `app/security/*` | Argon2id hashing, session tokens, CSRF, login throttling |
| `app/api/deps.py` | `get_tenant_context`, `require_role`, CSRF enforcement |
| `app/api/routers/*` | Versioned routes under `/api/v1` |
| `app/services/ingestion.py` | Contract → normalised rows → snapshot → detection → findings |
| `app/services/findings.py` | Status workflow, notes, history (carry-over lives in `services/ingestion.py`) |
| `app/services/reports.py` | Executive/technical aggregates, CSV (formula-injection safe), PDF (ReportLab) |
| `app/services/audit.py` | Append-only audit events |
| `app/detection/*` | Snapshot model, privileged-group catalogue, rules, scoring |
| `app/demo/generator.py` | Deterministic synthetic AD dataset |
| `app/cli.py` | `seed-demo`, `create-admin`, `sync-rules` |

## 4. Frontend

Next.js (App Router) + TypeScript + Tailwind, with a small in-repo component set (Button, Badge, Card, DataTable,
Filters, States). All data comes from `/api/v1` through one typed client (`src/lib/api.ts`), which adds the
CSRF header and handles 401 by redirecting to `/login`.

## 5. Collection architecture (future real AD)

See `collector/README.md`. The collector is read-only. It uses LDAP over TLS (LDAPS or StartTLS) with a
dedicated least-privilege account, collects only the attribute allow-list in the contract, and uploads with a
per-tenant API token (future). Status: **contract and stub only, not validated against a real AD.**
