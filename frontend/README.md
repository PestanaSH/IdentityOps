# IdentityOps frontend

Next.js (App Router) + TypeScript (strict) + Tailwind CSS. Hand-built component set, no UI kit, no chart library.

## Run locally

```bash
npm ci
BACKEND_URL=http://localhost:8000 npm run dev -- -p 3001
```

Open http://localhost:3001 and sign in with a demo account (see the repo `.env` / seed).

## Scripts

| Command | Purpose |
|---|---|
| `npm run dev` | Dev server |
| `npm run build` | Production build (`output: "standalone"`) |
| `npm run lint` | ESLint (Next.js core-web-vitals + TypeScript) |
| `npm run typecheck` | `tsc --noEmit` |
| `npm test` | Vitest unit tests (API client, formatting, workflow helpers) |

## How API access works

- The browser only talks to the Next.js origin. `/api/*` is forwarded to `BACKEND_URL` (default
  `http://localhost:8000`) by `src/proxy.ts`, which reads the variable **at runtime**. The same rewrite is
  declared in `next.config.ts`, but that copy is fixed at build time in standalone output, so the proxy
  takes precedence.
- `src/lib/api.ts` is the single fetch client: `credentials: "same-origin"`, `X-CSRF-Token` from the
  `io_csrf` cookie on POST/PATCH/PUT/DELETE, 401 → redirect to `/login?next=…`, and the backend error envelope
  → typed `ApiError`.
- The session cookie (`io_session`) is HttpOnly. Nothing is stored in localStorage.
- Role checks in the UI only hide or disable actions; the backend enforces every permission.

## Docker

```bash
docker build -t identityops-frontend .
docker run -p 3000:3000 -e BACKEND_URL=http://backend:8000 identityops-frontend
```

Multi-stage build on `node:24-alpine`, runs as a non-root user, listens on port 3000.
