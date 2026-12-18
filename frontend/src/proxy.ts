import { NextResponse, type NextRequest } from "next/server";
import { backendOrigin } from "@/lib/backend";

/**
 * Next.js Proxy (formerly "middleware"). Two jobs:
 *
 * 1. Same-origin BFF: forward `/api/*` to the FastAPI backend. The target is
 *    read from `process.env.BACKEND_URL` on every request, so the value set
 *    when the standalone server starts (e.g. `http://backend:8000` in docker
 *    compose) is honoured. `next.config.ts` rewrites alone would be frozen at
 *    build time.
 * 2. Optimistic page guard: a page request without the session cookie is sent
 *    to /login. This is only a UX shortcut; the backend validates the session
 *    on every API call and the client redirects on 401.
 */

const SESSION_COOKIE = "io_session";
const PUBLIC_PAGES = new Set(["/login"]);

export function proxy(request: NextRequest) {
  const { pathname, search } = request.nextUrl;

  if (pathname === "/api" || pathname.startsWith("/api/")) {
    const target = new URL(`${backendOrigin(process.env.BACKEND_URL)}${pathname}${search}`);
    // X-Forwarded-For: Next sets it from the TCP peer only when the request does not already carry one
    // (`??=`), and the socket address is not available here. Deployments MUST therefore put an edge
    // proxy in front that overwrites X-Forwarded-For (see docs/SECURITY.md, "Client IP attribution").
    // Stripping it here instead would collapse every user onto this proxy's IP (shared login throttle).
    return NextResponse.rewrite(target);
  }

  if (!PUBLIC_PAGES.has(pathname) && !request.cookies.has(SESSION_COOKIE)) {
    const login = request.nextUrl.clone();
    login.pathname = "/login";
    login.search = "";
    if (pathname !== "/") login.searchParams.set("next", `${pathname}${search}`);
    return NextResponse.redirect(login);
  }

  return NextResponse.next();
}

export const config = {
  matcher: [
    // Everything except Next.js internals and static files.
    "/((?!_next/static|_next/image|favicon.ico|robots.txt).*)",
  ],
};
