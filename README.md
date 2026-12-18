# IdentityOps

Identity Security & Active Directory Risk Assessment for B2B tenants. IdentityOps ingests a **read-only** snapshot
of a directory (users, groups, computers, OUs, memberships) and runs an explainable, rule-based detection engine
over it. Analysts triage the findings and export executive and technical reports.

> **Status: functional MVP, not production-ready.**
> - **Demo mode** (synthetic data, clearly flagged) works end to end.
> - **Real Active Directory collection is NOT implemented.** The Windows collector is a design stub that refuses to
>   run. Real data can enter only through the documented import contract (`POST /api/v1/assessments/import`),
>   which has been tested with synthetic documents only.
> - See [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) and the "Before production" list in
>   [`docs/SECURITY.md`](docs/SECURITY.md).

## Quick start

```bash
cp .env.example .env            # then set POSTGRES_PASSWORD and SEED_DEMO_PASSWORD to strong random values
docker compose up -d --build    # db + backend (runs migrations) + frontend
docker compose exec backend python -m app.cli seed-demo
open http://localhost:3000      # or the FRONTEND_PORT you set in .env
```

Sign in as `admin@northbridge.example`, `analyst@northbridge.example` or `viewer@northbridge.example`. The
password is the `SEED_DEMO_PASSWORD` value from your `.env`. There is also a second synthetic tenant,
`admin@southfield.example`, which you can use to see tenant isolation in action.

Then validate the running stack:

```bash
set -a; source .env; set +a; scripts/smoke.sh http://localhost:${FRONTEND_PORT:-3000}
```

Full instructions, test commands and troubleshooting are in [`docs/LOCAL_SETUP.md`](docs/LOCAL_SETUP.md).

## What it does

| Module | Summary |
|---|---|
| Auth & tenants | Argon2id passwords; server-side sessions (HttpOnly, SameSite=Strict); CSRF double-submit; roles Administrator / Security Analyst / Viewer; tenant taken only from the session |
| AD inventory | Users, groups, computers, OUs, direct and nested memberships, plus collection metadata. Each attribute carries provenance: *present / empty / never / not collected* |
| Detection | 8 versioned rules (inactive accounts, stale privileged accounts, privileged membership, orphaned privileged accounts, missing ownership, password-never-expires, excessive membership, metadata inconsistencies) with evidence, confidence, an explainable score and a recommendation |
| Dashboard | KPIs, severity/category breakdowns, trend across assessments, top and recent findings, all computed by the backend |
| Identity Explorer | Search and filter identities; detail view with provenance, nested group paths and findings |
| Findings | Open → Under Investigation → Accepted Risk / Resolved, with reasons, notes, history and audit events. No auto-remediation |
| Reporting | Executive summary (JSON + PDF), technical PDF, CSV (formula-injection safe). Every export is audited |

## Repository layout

```
backend/     FastAPI + SQLAlchemy 2 + Alembic + Pydantic 2 (Python 3.12, uv)
frontend/    Next.js 16 (App Router) + TypeScript + Tailwind 4
collector/   Collection contract v1 (JSON Schema + synthetic sample) and the Windows collector design stub
docs/        Architecture, security, threat model, rules, data model, API, setup, limitations, handover
infra/       PostgreSQL init (test database)
scripts/     smoke.sh: end-to-end checks against a running stack
```

## Documentation

[Architecture](docs/ARCHITECTURE.md) · [Product scope](docs/PRODUCT_SCOPE.md) ·
[Detection rules](docs/DETECTION_RULES.md) · [Security](docs/SECURITY.md) · [Threat model](docs/THREAT_MODEL.md) ·
[Data model](docs/DATA_MODEL.md) · [API](docs/API.md) · [Local setup](docs/LOCAL_SETUP.md) ·
[Known limitations](docs/KNOWN_LIMITATIONS.md) · [MVP handover](docs/MVP_HANDOVER.md) ·
[Collector](collector/README.md)
