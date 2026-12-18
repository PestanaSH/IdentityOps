import { describe, expect, it, vi } from "vitest";
import { ApiError, buildSearch, createApiClient, CSRF_HEADER, loginRedirectPath, readCookie, safeNextPath, toApiError } from "../api";

type Call = { url: string; init: RequestInit };

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function setup(responder: (call: Call) => Response | Promise<Response>, cookie = "io_csrf=tok-123; other=x") {
  const calls: Call[] = [];
  const onUnauthorized = vi.fn();
  const client = createApiClient({
    fetchImpl: (async (url: string, init: RequestInit) => {
      const call = { url, init };
      calls.push(call);
      return responder(call);
    }) as unknown as typeof fetch,
    getCookieString: () => cookie,
    onUnauthorized,
  });
  return { client, calls, onUnauthorized };
}

const headersOf = (c: Call) => c.init.headers as Record<string, string>;

describe("CSRF header injection", () => {
  it("adds X-CSRF-Token from the io_csrf cookie on POST, PATCH, PUT and DELETE", async () => {
    const { client, calls } = setup(() => jsonResponse(200, { ok: true }));
    await client.post("/a", { x: 1 });
    await client.patch("/b", { y: 2 });
    await client.put("/c", {});
    await client.del("/d");
    expect(calls).toHaveLength(4);
    for (const c of calls) expect(headersOf(c)[CSRF_HEADER]).toBe("tok-123");
    expect(calls.map((c) => c.init.method)).toEqual(["POST", "PATCH", "PUT", "DELETE"]);
  });

  it("does not send the CSRF header on GET", async () => {
    const { client, calls } = setup(() => jsonResponse(200, []));
    await client.get("/rules");
    expect(headersOf(calls[0])[CSRF_HEADER]).toBeUndefined();
  });

  it("decodes URL-encoded cookie values", async () => {
    const { client, calls } = setup(() => jsonResponse(200, {}), "a=1; io_csrf=ab%2Bcd%3D");
    await client.post("/x");
    expect(headersOf(calls[0])[CSRF_HEADER]).toBe("ab+cd=");
  });

  it("omits the header when there is no CSRF cookie (server will reject)", async () => {
    const { client, calls } = setup(() => jsonResponse(200, {}), "");
    await client.post("/x");
    expect(headersOf(calls[0])[CSRF_HEADER]).toBeUndefined();
  });

  it("always uses same-origin credentials, a relative /api/v1 URL and JSON body", async () => {
    const { client, calls } = setup(() => jsonResponse(200, {}));
    await client.patch("/findings/1/status", { status: "resolved", reason: "fixed it already" });
    expect(calls[0].url).toBe("/api/v1/findings/1/status");
    expect(calls[0].init.credentials).toBe("same-origin");
    expect(headersOf(calls[0])["Content-Type"]).toBe("application/json");
    expect(JSON.parse(calls[0].init.body as string)).toEqual({ status: "resolved", reason: "fixed it already" });
  });
});

describe("401 handling", () => {
  const envelope = { error: { code: "unauthenticated", message: "Authentication required", request_id: "rid-1" } };

  it("calls onUnauthorized and rejects with an ApiError", async () => {
    const { client, onUnauthorized } = setup(() => jsonResponse(401, envelope));
    const err = await client.get("/dashboard/summary").catch((e: unknown) => e);
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(401);
  });

  it("does not redirect when skipAuthRedirect is set (login form shows its own error)", async () => {
    const { client, onUnauthorized } = setup(() => jsonResponse(401, { error: { code: "unauthenticated", message: "Invalid credentials", request_id: "r" } }));
    await expect(client.post("/auth/login", {}, { skipAuthRedirect: true })).rejects.toMatchObject({ status: 401, message: "Invalid credentials" });
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it("does not redirect on 403", async () => {
    const { client, onUnauthorized } = setup(() => jsonResponse(403, { error: { code: "forbidden", message: "Nope", request_id: "r" } }));
    await expect(client.get("/members")).rejects.toMatchObject({ status: 403, code: "forbidden" });
    expect(onUnauthorized).not.toHaveBeenCalled();
  });
});

describe("error envelope parsing", () => {
  it("maps {error:{code,message,request_id,details}} to ApiError fields", async () => {
    const body = { error: { code: "validation_error", message: "Request validation failed", request_id: "abc", details: [{ loc: ["query", "sort"] }] } };
    const { client } = setup(() => jsonResponse(422, body));
    const err = (await client.get("/findings").catch((e: unknown) => e)) as ApiError;
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(422);
    expect(err.code).toBe("validation_error");
    expect(err.message).toBe("Request validation failed");
    expect(err.requestId).toBe("abc");
    expect(err.details).toEqual([{ loc: ["query", "sort"] }]);
  });

  it("surfaces 409 conflict messages from the server", async () => {
    const { client } = setup(() => jsonResponse(409, { error: { code: "conflict", message: "Finding already has this status", request_id: "x" } }));
    await expect(client.patch("/findings/1/status", { status: "open" })).rejects.toMatchObject({ status: 409, code: "conflict", message: "Finding already has this status" });
  });

  it("falls back to a generic message for non-JSON responses and uses x-request-id", async () => {
    const res = new Response("<html>Bad gateway</html>", { status: 502, headers: { "x-request-id": "hdr-9" } });
    const err = await toApiError(res);
    expect(err.status).toBe(502);
    expect(err.code).toBe("http_502");
    expect(err.message).toMatch(/unreachable/i);
    expect(err.requestId).toBe("hdr-9");
  });

  it("uses FastAPI {detail} strings when there is no envelope", async () => {
    const err = await toApiError(jsonResponse(400, { detail: "Bad thing" }));
    expect(err.message).toBe("Bad thing");
  });

  it("does not trust a malformed envelope", async () => {
    const err = await toApiError(jsonResponse(500, { error: "boom" }));
    expect(err.code).toBe("http_500");
  });

  it("turns network failures into ApiError(status 0)", async () => {
    const { client } = setup(() => {
      throw new TypeError("Failed to fetch");
    });
    await expect(client.get("/x")).rejects.toMatchObject({ status: 0, code: "network_error" });
  });
});

describe("responses", () => {
  it("returns undefined for 204 No Content", async () => {
    const { client } = setup(() => new Response(null, { status: 204 }));
    await expect(client.post("/auth/logout")).resolves.toBeUndefined();
  });

  it("parses JSON bodies", async () => {
    const { client } = setup(() => jsonResponse(200, { total: 3 }));
    await expect(client.get<{ total: number }>("/x")).resolves.toEqual({ total: 3 });
  });

  it("serialises query arrays as repeated keys and drops empty values", async () => {
    const { client, calls } = setup(() => jsonResponse(200, {}));
    await client.get("/findings", { query: { severity: ["critical", "high"], q: "", rule_id: undefined, privileged: false, page: 2 } });
    expect(calls[0].url).toBe("/api/v1/findings?severity=critical&severity=high&privileged=false&page=2");
  });
});

describe("helpers", () => {
  it("readCookie finds exact names only", () => {
    expect(readCookie("xio_csrf=bad; io_csrf=good", "io_csrf")).toBe("good");
    expect(readCookie("", "io_csrf")).toBeNull();
  });

  it("buildSearch encodes special characters", () => {
    expect(buildSearch({ ou: "OU=A B,DC=x" })).toBe("?ou=OU%3DA+B%2CDC%3Dx");
  });

  it("safeNextPath only allows same-origin app paths", () => {
    expect(safeNextPath("/findings?severity=high")).toBe("/findings?severity=high");
    expect(safeNextPath("https://evil.example")).toBe("/");
    expect(safeNextPath("//evil.example")).toBe("/");
    expect(safeNextPath("/\\evil.example")).toBe("/");
    expect(safeNextPath("/login")).toBe("/");
    expect(safeNextPath("/api/v1/auth/logout")).toBe("/");
    expect(safeNextPath(null)).toBe("/");
  });

  it("loginRedirectPath preserves the current page", () => {
    expect(loginRedirectPath("/findings/1")).toBe("/login?next=%2Ffindings%2F1");
    expect(loginRedirectPath("/login?next=x")).toBe("/login");
  });
});
