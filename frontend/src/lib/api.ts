/**
 * The single typed fetch client for the IdentityOps API.
 *
 * - All calls go to the same origin (`/api/v1/...`); the Next.js server proxies
 *   them to the backend. The browser never talks to the backend origin.
 * - `credentials: "same-origin"` sends the HttpOnly `io_session` cookie.
 * - State-changing methods echo the readable `io_csrf` cookie in `X-CSRF-Token`
 *   (double-submit CSRF defence).
 * - 401 on any call other than login → `onUnauthorized` (redirect to /login).
 * - The backend error envelope `{error:{code,message,request_id}}` becomes a
 *   typed `ApiError`.
 * - No token is ever stored in localStorage/sessionStorage.
 */

import type { ErrorEnvelope } from "./types";

export const API_BASE = "/api/v1";
export const CSRF_COOKIE = "io_csrf";
export const CSRF_HEADER = "X-CSRF-Token";

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

export type HttpMethod = "GET" | "POST" | "PATCH" | "PUT" | "DELETE";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly details: unknown;

  constructor(status: number, code: string, message: string, requestId: string | null = null, details: unknown = undefined) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = details;
  }
}

export function isApiError(e: unknown): e is ApiError {
  return e instanceof ApiError;
}

/** Read one cookie value from a `document.cookie`-style string. */
export function readCookie(cookieString: string, name: string): string | null {
  for (const part of cookieString.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key === name) {
      const raw = part.slice(idx + 1).trim();
      try {
        return decodeURIComponent(raw);
      } catch {
        return raw;
      }
    }
  }
  return null;
}

function isEnvelope(body: unknown): body is ErrorEnvelope {
  if (typeof body !== "object" || body === null || !("error" in body)) return false;
  const err = (body as { error: unknown }).error;
  return (
    typeof err === "object" &&
    err !== null &&
    typeof (err as { code?: unknown }).code === "string" &&
    typeof (err as { message?: unknown }).message === "string"
  );
}

const GENERIC_MESSAGES: Record<number, string> = {
  400: "The request was not accepted.",
  401: "Authentication required.",
  403: "You do not have permission to perform this action.",
  404: "The requested item was not found.",
  409: "The request conflicts with the current state.",
  422: "The request was not valid.",
  429: "Too many requests. Please wait and try again.",
  502: "The API is unreachable. Please try again shortly.",
  503: "The service is temporarily unavailable.",
};

/** Turn a non-2xx response into an ApiError, parsing the backend envelope when present. */
export async function toApiError(res: Response): Promise<ApiError> {
  let body: unknown = undefined;
  const text = await res.text().catch(() => "");
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = undefined;
    }
  }
  const headerRequestId = res.headers.get("x-request-id");
  if (isEnvelope(body)) {
    const { code, message, request_id, details } = body.error;
    return new ApiError(res.status, code, message, request_id ?? headerRequestId, details);
  }
  // FastAPI default `{detail: ...}` or a non-JSON proxy error page.
  let message = GENERIC_MESSAGES[res.status] ?? `Request failed (HTTP ${res.status}).`;
  if (body && typeof body === "object" && typeof (body as { detail?: unknown }).detail === "string") {
    message = (body as { detail: string }).detail;
  }
  return new ApiError(res.status, `http_${res.status}`, message, headerRequestId);
}

export type QueryValue = string | number | boolean | null | undefined | ReadonlyArray<string | number>;
export type Query = Record<string, QueryValue>;

/** Serialise query params; arrays repeat the key (`severity=a&severity=b`), empties are dropped. */
export function buildSearch(query?: Query): string {
  if (!query) return "";
  const sp = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) {
      for (const v of value) sp.append(key, String(v));
    } else {
      sp.append(key, String(value));
    }
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

export function apiUrl(path: string, query?: Query): string {
  const clean = path.startsWith("/") ? path : `/${path}`;
  return `${API_BASE}${clean}${buildSearch(query)}`;
}

export interface RequestOptions {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
  /** Do not trigger the global 401 redirect (used by login and the session probe). */
  skipAuthRedirect?: boolean;
}

export interface ApiClientDeps {
  fetchImpl: typeof fetch;
  getCookieString: () => string;
  onUnauthorized: () => void;
}

export interface ApiClient {
  request<T>(method: HttpMethod, path: string, opts?: RequestOptions): Promise<T>;
  get<T>(path: string, opts?: Omit<RequestOptions, "body">): Promise<T>;
  post<T>(path: string, body?: unknown, opts?: Omit<RequestOptions, "body">): Promise<T>;
  patch<T>(path: string, body?: unknown, opts?: Omit<RequestOptions, "body">): Promise<T>;
  put<T>(path: string, body?: unknown, opts?: Omit<RequestOptions, "body">): Promise<T>;
  del<T>(path: string, opts?: Omit<RequestOptions, "body">): Promise<T>;
}

export function createApiClient(deps: ApiClientDeps): ApiClient {
  async function request<T>(method: HttpMethod, path: string, opts: RequestOptions = {}): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    if (!SAFE_METHODS.has(method)) {
      const csrf = readCookie(deps.getCookieString(), CSRF_COOKIE);
      if (csrf) headers[CSRF_HEADER] = csrf;
    }

    let res: Response;
    try {
      res = await deps.fetchImpl(apiUrl(path, opts.query), {
        method,
        headers,
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
        credentials: "same-origin",
        cache: "no-store",
        signal: opts.signal,
      });
    } catch (e) {
      if (e instanceof DOMException && e.name === "AbortError") throw e;
      throw new ApiError(0, "network_error", "Could not reach the server. Check your connection and try again.");
    }

    if (res.status === 401 && !opts.skipAuthRedirect) {
      const err = await toApiError(res);
      deps.onUnauthorized();
      throw err;
    }
    if (!res.ok) throw await toApiError(res);
    if (res.status === 204) return undefined as T;
    const text = await res.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  return {
    request,
    get: (path, opts) => request("GET", path, opts),
    post: (path, body, opts) => request("POST", path, { ...opts, body }),
    patch: (path, body, opts) => request("PATCH", path, { ...opts, body }),
    put: (path, body, opts) => request("PUT", path, { ...opts, body }),
    del: (path, opts) => request("DELETE", path, opts),
  };
}

/** Same-origin path for /login with a safe `next` back-link. */
export function loginRedirectPath(currentPath: string): string {
  if (!currentPath.startsWith("/") || currentPath.startsWith("//") || currentPath.startsWith("/login")) {
    return "/login";
  }
  return `/login?next=${encodeURIComponent(currentPath)}`;
}

let redirecting = false;

/** Browser singleton used by the app. */
export const api: ApiClient = createApiClient({
  fetchImpl: (...args) => fetch(...args),
  getCookieString: () => (typeof document === "undefined" ? "" : document.cookie),
  onUnauthorized: () => {
    if (typeof window === "undefined" || redirecting) return;
    redirecting = true;
    const here = `${window.location.pathname}${window.location.search}`;
    window.location.assign(loginRedirectPath(here));
  },
});

/** Validate a `next` query value so the login page can only bounce to a same-origin app path. */
export function safeNextPath(next: string | null | undefined): string {
  if (!next || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return "/";
  if (next.startsWith("/login") || next.startsWith("/api")) return "/";
  return next;
}
