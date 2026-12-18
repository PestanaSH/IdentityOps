# Project Discovery

Date: 2026-12-17

## Repository state at start

| Item | Finding |
|---|---|
| Repository | `IdentityOps/`, git initialised on `main`, **no commits**, remote `git@github.com:PestanaSH/IdentityOps.git` |
| Existing code | None |
| Existing docs / config | None |
| Tests / coverage | None |
| Incomplete implementations | None (greenfield) |
| Security issues inherited | None (no code) |

**Conclusion:** this is a new project. There is no existing architecture to preserve, so the stack in the
build brief (FastAPI / PostgreSQL / SQLAlchemy / Alembic / Pydantic + Next.js / TypeScript / Tailwind) is
adopted as the baseline.

## Local toolchain observed

| Tool | Version | Notes |
|---|---|---|
| Docker / Compose | 29.3 / v5.1 | Used for PostgreSQL and the full stack |
| Python | 3.12.13 (via `uv`) | Matches the backend container image |
| Node.js | 26.x | Frontend build |
| uv | present | Backend dependency management + lockfile |

Host ports 5432 and 3000 were already in use on the development machine. As a result, PostgreSQL is published on
`127.0.0.1:5433`, and the frontend port is configurable through `FRONTEND_PORT`.

## Architectural risks identified up-front

1. **Multi-tenant isolation.** A single bug in a query can leak one customer's AD inventory to another.
   Mitigation: one tenant-scoped data-access path, tenant taken only from the server-side session, and
   automated cross-tenant IDOR tests.
2. **Data-quality ambiguity.** AD attributes such as `lastLogonTimestamp` are replicated lazily and can be
   absent for several reasons. Treating "not collected" as "never logged on" produces false positives.
   Mitigation: explicit attribute-state model (see `DATA_MODEL.md`).
3. **Over-claiming.** Security products lose credibility when they label accounts as "compromised" or present
   home-made scores as standards. Mitigation: findings use investigative language, and scoring is documented
   and explainable.
4. **Real AD collection cannot be validated here.** No authorised AD environment is available, so the
   collector is shipped as a contract plus a clearly marked, unvalidated reference stub.
