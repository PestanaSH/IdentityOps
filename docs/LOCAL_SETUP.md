# Local Setup

## Prerequisites

| Tool | Version used | Needed for |
|---|---|---|
| Docker + Compose v2 | Docker 28 | Full stack |
| Python | 3.12 (managed by `uv`) | Backend development and tests |
| uv | 0.9 | Backend dependency management |
| Node.js | 24 | Frontend development and tests |

## 1. Configure

```bash
cp .env.example .env
```

Edit `.env`:

| Variable | Notes |
|---|---|
| `POSTGRES_PASSWORD` | Strong random value (`openssl rand -hex 24`) |
| `SEED_DEMO_PASSWORD` | Password for the synthetic demo users (at least 12 characters). If unset, `seed-demo` generates one and prints it once |
| `DB_PORT` | Host port for PostgreSQL (default 5433, which avoids clashing with a local 5432) |
| `BACKEND_PORT` / `FRONTEND_PORT` | Host ports (defaults 8000 / 3000). All ports bind to 127.0.0.1 only |
| `COOKIE_SECURE` | `.env.example` sets `false` so cookies work on plain `http://localhost`. Compose defaults to `true`. Must be `true` behind TLS |
| `TRUSTED_PROXIES` | CIDRs allowed to supply `X-Forwarded-For`. The compose default is the frontend container's fixed IP (`172.30.57.10/32`) |
| `DEMO_MODE_ENABLED` | `true` allows synthetic datasets. Startup refuses `true` together with `ENVIRONMENT=production` |
| `MAX_IMPORT_BYTES` | Maximum size of an import document (default 20 MB) |
| `INGEST_WORKERS` / `INGEST_TIMEOUT_SECONDS` | Background ingestion threads per process (default 2) and the per-assessment time limit (default 600 s) |
| `ACCEPTANCE_DEFAULT_DAYS` / `ACCEPTANCE_MAX_DAYS` | Validity of risk acceptances (defaults 90 / 365) |
| `MAINTENANCE_INTERVAL_SECONDS` | Sweep that fails stale jobs and reopens lapsed acceptances (default 900; `0` disables it, then run `python -m app.cli maintenance` from cron) |

`.env` is git-ignored. Never commit it.

## 2. Run the full stack (Docker Compose)

```bash
docker compose up -d --build
docker compose ps                       # db, backend and frontend should be healthy
docker compose exec backend python -m app.cli seed-demo
```

- The backend runs `alembic upgrade head` on start.
- `seed-demo` creates two synthetic tenants:
  - **northbridge**: 4 assessments (-90, -60, -30 and 0 days), so the trend chart has data.
  - **southfield**: 1 assessment.
- `seed-demo` is idempotent. `--reset-passwords` resets the demo users to the current `SEED_DEMO_PASSWORD`.

Open `http://localhost:${FRONTEND_PORT}` and sign in:

| Email | Role | Tenant |
|---|---|---|
| `admin@northbridge.example` | Administrator | Northbridge (synthetic) |
| `analyst@northbridge.example` | Security Analyst | Northbridge (synthetic) |
| `viewer@northbridge.example` | Viewer | Northbridge (synthetic) |
| `admin@southfield.example` | Administrator | Southfield (synthetic) |

### End-to-end smoke test

```bash
set -a; source .env; set +a
scripts/smoke.sh http://localhost:${FRONTEND_PORT:-3000}
```

The script checks, through the frontend proxy:
- health;
- 401 without a session;
- login;
- the dashboard;
- CSRF enforcement;
- a status change and a note;
- identity detail;
- PDF and CSV exports;
- RBAC denial;
- a cross-tenant 404;
- logout and session revocation.

> The smoke test writes to the demo data: it moves one finding to `under_investigation` and adds a note.

### Bootstrap a real tenant (no demo data)

```bash
docker compose exec backend python -m app.cli create-admin \
  --tenant-slug acme --tenant-name "Acme Corp" --email admin@acme.example --full-name "Acme Admin"
```

The command prompts for the password (or reads `IDENTITYOPS_ADMIN_PASSWORD`). Note: `docker compose exec -T` has no TTY, so use the variable there. Real directory data enters only through `POST /api/v1/assessments/import`
(contract v1, see `collector/README.md`). Generating that document from a real AD is **not implemented**.

## 3. Backend development

```bash
cd backend
uv sync
docker compose up -d db                 # from the repo root: PostgreSQL only
export DATABASE_URL="postgresql+psycopg://identityops:<password>@127.0.0.1:5433/identityops"
uv run alembic upgrade head
uv run python -m app.cli seed-demo
uv run uvicorn app.main:app --reload --port 8000
```

Swagger UI is at `http://localhost:8000/api/v1/docs` (disabled when `ENVIRONMENT=production`).

### Tests and quality gates

The tests need the `identityops_test` database. `infra/postgres/01-create-test-db.sql` creates it on the first
start of the db volume. The suite refuses to run against a database whose name does not end in `_test`, and it
drops and recreates the schema.

```bash
cd backend
set -a; source ../.env; set +a          # POSTGRES_* and DB_PORT; the test DB URL is derived from them
uv run pytest -q                        # 173 tests: rules, generator/contract, API, tenant isolation, authz, hardening
uv run pytest --cov=app -q              # coverage
uv run ruff check . && uv run ruff format --check .
uv run mypy app                         # strict
uv run pip-audit                        # dependency CVEs
```

`TEST_DATABASE_URL` overrides the derived URL.

## 4. Frontend development

```bash
cd frontend
npm ci
BACKEND_URL=http://localhost:8000 npm run dev -- -p 3001
npm run typecheck && npm run lint && npm test && npm run build
npm audit --omit=dev
```

## Continuous integration

`.github/workflows/ci.yml` runs the same gates on every pull request and push to `main`:

- **backend:** ruff, mypy strict, pytest against a PostgreSQL 16 service container (coverage must stay at least 85%), and `pip-audit --strict`;
- **frontend:** typecheck, lint, Vitest, `next build`, and `npm audit` on runtime dependencies;
- **containers:** `docker compose config` and image build, without pushing.

Third-party actions are pinned by commit SHA, and the workflow token is read-only. To update an action, bump the
SHA and the `# vX.Y.Z` comment together.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Login succeeds but the next request returns 401 | `COOKIE_SECURE=true` on plain HTTP: the browser drops `Secure` cookies. Set `COOKIE_SECURE=false` in `.env` for local HTTP |
| Port already in use | Change `DB_PORT`, `BACKEND_PORT` or `FRONTEND_PORT` in `.env` |
| `identityops_test` does not exist | The db volume was created before the init script existed. Run `docker compose exec db psql -U identityops -c 'CREATE DATABASE identityops_test'` |
| Login returns 429 | Login throttles (per IP, and per account+IP after 5 failures). Wait for the `Retry-After` period or restart the backend (limiters are in memory) |
| Import/demo returns 202 but nothing changes | Processing runs in the background; the banner shows "Assessment in progress". Poll `GET /api/v1/assessments/{id}` (the `Location` header) |
| Import returns 409 / 429 | An ingestion is already running for this tenant (409) or the server is busy (429). Retry after `Retry-After` |
| Assessment `failed` with "nesting" or "time limit" | Group nesting deeper than 32 levels, or processing exceeded `INGEST_TIMEOUT_SECONDS` |
| Assessment `failed` with "interrupted" | The backend restarted while it was processing; run it again |
| Startup fails with a settings error | The production guard: `ENVIRONMENT=production` requires `COOKIE_SECURE=true` and `DEMO_MODE_ENABLED=false`; `*` is refused in `CORS_ORIGINS` |
| Reset everything | `docker compose down -v` (destroys all data) |
