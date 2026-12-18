# API v1

- Base path: `/api/v1`. The OpenAPI schema is at `/api/v1/openapi.json`, with Swagger UI at `/api/v1/docs` (both are disabled when
  `ENVIRONMENT=production`). A snapshot is kept at [`docs/contracts/openapi.json`](contracts/openapi.json).
- Auth: `io_session` cookie from `POST /auth/login`. Unsafe methods (POST/PATCH/PUT/DELETE) require
  `X-CSRF-Token: <io_csrf cookie>`.
- The tenant is always taken from the session. No endpoint accepts a tenant id.
- Errors: `{"error": {"code": "...", "message": "...", "request_id": "..."}}`, declared as `ErrorResponse` on every route in OpenAPI. Validation errors add
  `details[]` (at most 20) and **never echo submitted values**.
- Rate limits return 429 with `Retry-After`.
- Pagination: `?page=1&page_size=50` (max 200; `page` ≤ 10 000), response `{items, total, page, page_size}`.
- `assessment_id` is optional on read endpoints. It defaults to the tenant's latest completed assessment.

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | `/health/live`, `/health/ready` | – | Liveness / DB readiness |
| POST | `/auth/login` | – | `{email, password, tenant_slug?}` → sets cookies, returns `MeResponse`. 401 generic, 429 rate limited |
| POST | `/auth/logout` | any | Revokes the session (204) |
| GET | `/auth/me` | any | Current user, role, tenant, session expiry |
| GET | `/dashboard/summary` | viewer | KPIs, open findings by severity/category, status distribution, top and recent findings, trend |
| GET | `/assessments` | viewer | List of assessments (all states) |
| GET | `/assessments/latest` | viewer | `{completed, in_progress, last_failed}`: what dashboards show, the in-flight run and a failure newer than the latest completed one |
| GET | `/assessments/{id}` | viewer | Assessment metadata, stats, `status` (`processing`/`completed`/`failed`) and `error_message`. Poll this after a 202 |
| POST | `/assessments/demo` | admin | Queue a **synthetic** dataset (only if `DEMO_MODE_ENABLED`). **202** + `Location`; 409 if this tenant is already ingesting, 429 if the server is busy |
| POST | `/assessments/import?name=` | admin | Ingest a contract-v1 collection document (see `collector/README.md`). Authenticated **before** the body is read (401 without a session). **202** + `Location`; 413 over `MAX_IMPORT_BYTES`; 422 for schema errors; problems found while processing (nesting > 32, time limit) end as `status: failed` with `error_message`; 409/429 as for demo |
| GET | `/identities` | viewer | Filters: `q`, `status` (enabled/disabled/unknown), `department`, `ou`, `privileged`, `has_findings`; `sort` = risk/name/last_logon/groups |
| GET | `/identities/facets` | viewer | Department and OU values with counts |
| GET | `/identities/{id}` | viewer | Full attributes with provenance, manager link, direct and nested groups, findings |
| GET | `/groups` | viewer | Filters: `q`, `privileged`; `sort` = name/members |
| GET | `/groups/{id}` | viewer | Members (max 2000), member_of (closure), privilege reason |
| GET | `/computers` | viewer | Inventory |
| GET | `/findings` | viewer | Filters: repeatable `severity`, `category`, `status`, `confidence`; `rule_id`, `identity_id`, `q`; `sort` = score/severity/detected/account |
| GET | `/findings/{id}` | viewer | Evidence, score breakdown, notes, status history |
| PATCH | `/findings/{id}/status` | analyst | `{status, reason?, accepted_until?}`. `accepted_until` (date, only for `accepted_risk`): last valid day, default +90 days, max +365, must be in the future. A reason of ≥ 10 chars is required for `accepted_risk` and `resolved`; only admins may accept or resolve **critical/high** findings (403); 409 if unchanged. Writes history and an audit event |
| POST | `/findings/{id}/notes` | analyst | `{body}` (1–5000 chars). Audited |
| GET | `/reports/executive` | viewer | Executive summary (JSON) |
| GET | `/reports/executive.pdf` | viewer | Executive PDF. Audited |
| GET | `/reports/technical.pdf` | viewer | Technical PDF with evidence for every finding. Audited |
| GET | `/reports/findings.csv` | viewer | CSV (UTF-8 BOM, formula-injection-safe). Audited |
| GET | `/rules` | viewer | Rule catalogue |
| GET | `/audit-events?action=` | admin | Tenant audit log |
| GET | `/members` | admin | Tenant members (`last_login_at` is per tenant) |
| POST | `/members` | admin | `{email, full_name, role, initial_password}` (≥ 12 chars) |
| PATCH | `/members/{membership_id}` | admin | `{role?, is_active?}`. Self-demotion is blocked, the last active admin is protected, role changes revoke sessions, and users in other tenants cannot be deactivated |

## Example (curl)

```bash
B=http://localhost:8000/api/v1; J=cookies.txt
curl -s -c $J -X POST $B/auth/login -H 'content-type: application/json' \
     -d '{"email":"analyst@northbridge.example","password":"<password>"}'
CSRF=$(awk '/io_csrf/ {print $7}' $J)
curl -s -b $J "$B/findings?severity=critical&severity=high"
curl -s -b $J -X PATCH $B/findings/<id>/status -H 'content-type: application/json' \
     -H "X-CSRF-Token: $CSRF" -d '{"status":"under_investigation"}'
curl -s -b $J -OJ $B/reports/executive.pdf
```
