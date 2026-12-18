import { describe, expect, it } from "vitest";
import { ApiError } from "../api";
import { classifyEvidence, isStateValue, objectListItemTitle } from "../evidence";
import { requiresJustification, validateNewMember, validateNote, validateStatusChange } from "../findingWorkflow";
import { loginErrorMessage, normalizeTenantSlug, TENANT_SLUG_HELP, validateTenantSlug } from "../loginErrors";
import { can, hasRole } from "../permissions";
import { getBool, getEnum, getEnumList, getPage, mergeQuery } from "../query";
import { splitInlineCode } from "../../components/ui/InlineCode";

describe("finding status workflow (mirrors the server)", () => {
  it("requires a justification only for accepted_risk and resolved", () => {
    expect(requiresJustification("accepted_risk")).toBe(true);
    expect(requiresJustification("resolved")).toBe(true);
    expect(requiresJustification("under_investigation")).toBe(false);
    expect(requiresJustification("open")).toBe(false);
  });

  it("rejects short or blank justifications", () => {
    expect(validateStatusChange("open", "resolved", "short")).toMatch(/at least 10/);
    expect(validateStatusChange("open", "accepted_risk", "          ")).toMatch(/at least 10/);
    expect(validateStatusChange("open", "resolved", "Owner confirmed removal")).toBeNull();
    expect(validateStatusChange("open", "under_investigation", "")).toBeNull();
  });

  it("rejects a no-op change and overlong reasons", () => {
    expect(validateStatusChange("open", "open", "")).toMatch(/different/);
    expect(validateStatusChange("open", "resolved", "x".repeat(2001))).toMatch(/at most/);
  });

  it("validates notes and new members", () => {
    expect(validateNote("   ")).toMatch(/empty/);
    expect(validateNote("Checked with HR")).toBeNull();
    expect(validateNewMember({ email: "a@b.example", fullName: "A B", password: "x".repeat(12) })).toEqual({});
    const errs = validateNewMember({ email: "nope", fullName: " ", password: "short" });
    expect(Object.keys(errs).sort()).toEqual(["email", "fullName", "password"]);
  });
});

describe("permissions", () => {
  it("ranks roles", () => {
    expect(hasRole("admin", "analyst")).toBe(true);
    expect(hasRole("viewer", "analyst")).toBe(false);
    expect(hasRole(undefined, "viewer")).toBe(false);
  });
  it("maps capabilities", () => {
    expect(can.triageFindings("analyst")).toBe(true);
    expect(can.triageFindings("viewer")).toBe(false);
    expect(can.runDemoAssessment("analyst")).toBe(false);
    expect(can.manageMembers("admin")).toBe(true);
    expect(can.viewAuditLog("analyst")).toBe(false);
  });
});

describe("URL query state", () => {
  it("parses and validates values", () => {
    const sp = new URLSearchParams("severity=high&severity=bogus&severity=critical&status=x&privileged=true&page=3");
    expect(getEnumList(sp, "severity", ["critical", "high", "medium"] as const)).toEqual(["critical", "high"]);
    expect(getEnum(sp, "status", ["enabled", "disabled"] as const)).toBeUndefined();
    expect(getBool(sp, "privileged")).toBe(true);
    expect(getBool(sp, "missing")).toBeUndefined();
    expect(getPage(sp)).toBe(3);
    expect(getPage(new URLSearchParams("page=-2"))).toBe(1);
    expect(getPage(new URLSearchParams("page=abc"))).toBe(1);
  });

  it("resets the page when a filter changes and removes empty values", () => {
    const next = mergeQuery(new URLSearchParams("q=ana&page=4&status=enabled"), { status: "", severity: ["high", "low"] });
    expect(next.toString()).toBe("q=ana&severity=high&severity=low");
  });

  it("keeps other filters when only the page changes", () => {
    expect(mergeQuery(new URLSearchParams("q=ana"), { page: 2 }).toString()).toBe("q=ana&page=2");
    expect(mergeQuery(new URLSearchParams("q=ana&page=2"), { page: 1 }).toString()).toBe("q=ana");
  });
});

describe("evidence classification", () => {
  it("classifies values for rendering", () => {
    expect(classifyEvidence("path", ["Domain Admins", "Administrators"])).toBe("path");
    expect(classifyEvidence("other", ["a", "b"])).toBe("primitive-list");
    expect(classifyEvidence("privileged_groups", [{ name: "X" }])).toBe("object-list");
    expect(classifyEvidence("last_logon", { state: "present", value: "2025-01-01T00:00:00Z" })).toBe("state");
    expect(classifyEvidence("identity", { enabled: true })).toBe("object");
    expect(classifyEvidence("x", null)).toBe("empty");
    expect(classifyEvidence("x", {})).toBe("empty");
    expect(classifyEvidence("x", false)).toBe("boolean");
  });

  it("detects provenance wrappers strictly", () => {
    expect(isStateValue({ state: "never" })).toBe(true);
    expect(isStateValue({ state: "present", value: 1, extra: 2 })).toBe(false);
  });

  it("titles object list items", () => {
    expect(objectListItemTitle({ name: "Domain Admins" }, 0)).toBe("Domain Admins");
    expect(objectListItemTitle({ foo: 1 }, 2)).toBe("Item 3");
  });
});

describe("login error messages", () => {
  it("keeps 401 generic and explains rate limiting", () => {
    expect(loginErrorMessage(new ApiError(401, "unauthenticated", "Invalid credentials"))).toMatch(/Sign-in failed/);
    expect(loginErrorMessage(new ApiError(401, "unauthenticated", "Invalid credentials"))).not.toMatch(/Invalid credentials/);
    expect(loginErrorMessage(new ApiError(429, "rate_limited", "Too many"))).toMatch(/Too many sign-in attempts/);
    expect(loginErrorMessage(new Error("x"))).toMatch(/temporarily unavailable/);
  });
});

describe("inline code", () => {
  it("splits backticked segments", () => {
    expect(splitInlineCode("at least `inactive_days` days")).toEqual([
      { code: false, text: "at least " },
      { code: true, text: "inactive_days" },
      { code: false, text: " days" },
    ]);
    expect(splitInlineCode("unmatched `tick")).toEqual([
      { code: false, text: "unmatched " },
      { code: false, text: "tick" },
    ]);
  });
});

describe("backend origin for the /api proxy", async () => {
  const { backendOrigin } = await import("../backend");
  it("defaults to localhost and strips trailing slashes", () => {
    expect(backendOrigin(undefined)).toBe("http://localhost:8000");
    expect(backendOrigin("  ")).toBe("http://localhost:8000");
    expect(backendOrigin("http://backend:8000/")).toBe("http://backend:8000");
  });
});


describe("login organisation ID", () => {
  it("is optional and accepts slugs (case/whitespace normalised)", () => {
    expect(validateTenantSlug("")).toBeNull();
    expect(validateTenantSlug("  Northbridge ")).toBeNull();
    expect(normalizeTenantSlug("  Northbridge ")).toBe("northbridge");
  });

  it("rejects display names with a helpful message", () => {
    expect(validateTenantSlug("Northbridge Demo Ltd (synthetic)")).toBe(TENANT_SLUG_HELP);
  });

  it("maps a server 422 on tenant_slug to the specific message", () => {
    const err = new ApiError(422, "validation_error", "Request validation failed", null, [{ loc: ["body", "tenant_slug"], msg: "bad" }]);
    expect(loginErrorMessage(err)).toBe(TENANT_SLUG_HELP);
    const other = new ApiError(422, "validation_error", "Request validation failed", null, [{ loc: ["body", "email"], msg: "bad" }]);
    expect(loginErrorMessage(other)).toMatch(/valid email/);
  });
});
