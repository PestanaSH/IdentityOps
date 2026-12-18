import { describe, expect, it, vi } from "vitest";
import { waitForAssessment } from "../assessmentJobs";
import { ACCEPTANCE_MAX_DAYS, isoDatePlus, validateAcceptanceDate } from "../findingWorkflow";
import type { AssessmentOut, AssessmentStatus } from "../types";

const assessment = (status: AssessmentStatus, extra: Partial<AssessmentOut> = {}) =>
  ({ id: "a1", name: "Demo", status, error_message: null, ...extra }) as AssessmentOut;

describe("waitForAssessment", () => {
  it("polls until the assessment leaves processing", async () => {
    const fetch = vi
      .fn()
      .mockResolvedValueOnce(assessment("processing"))
      .mockResolvedValueOnce(assessment("processing"))
      .mockResolvedValueOnce(assessment("completed"));
    const sleep = vi.fn().mockResolvedValue(undefined);
    const a = await waitForAssessment("a1", { fetch, sleep });
    expect(a.status).toBe("completed");
    expect(fetch).toHaveBeenCalledTimes(3);
    expect(sleep.mock.calls.map((c) => c[0])).toEqual([500, 750]); // backoff
  });

  it("returns failed assessments with their error message", async () => {
    const fetch = vi.fn().mockResolvedValue(assessment("failed", { error_message: "nesting too deep" }));
    const a = await waitForAssessment("a1", { fetch, sleep: async () => undefined });
    expect(a.status).toBe("failed");
    expect(a.error_message).toBe("nesting too deep");
  });

  it("gives up after the timeout", async () => {
    const fetch = vi.fn().mockResolvedValue(assessment("processing"));
    await expect(waitForAssessment("a1", { fetch, sleep: async () => undefined, timeoutMs: -1 })).rejects.toThrow(/still processing/);
  });

  it("stops when aborted", async () => {
    const ctrl = new AbortController();
    ctrl.abort();
    await expect(waitForAssessment("a1", { fetch: vi.fn(), signal: ctrl.signal })).rejects.toThrow(/Aborted/);
  });
});

describe("acceptance end date (mirrors the server)", () => {
  const today = new Date(Date.UTC(2026, 11, 18));

  it("is optional (server default applies)", () => {
    expect(validateAcceptanceDate("", today)).toBeNull();
  });

  it("must be after today and within the maximum", () => {
    expect(validateAcceptanceDate("2026-12-18", today)).toMatch(/after today/);
    expect(validateAcceptanceDate("2026-12-19", today)).toBeNull();
    expect(validateAcceptanceDate(isoDatePlus(today, ACCEPTANCE_MAX_DAYS), today)).toBeNull();
    expect(validateAcceptanceDate(isoDatePlus(today, ACCEPTANCE_MAX_DAYS + 1), today)).toMatch(/at most/);
    expect(validateAcceptanceDate("19-12-2026", today)).toMatch(/valid date/);
  });

  it("computes UTC calendar dates across month and year boundaries", () => {
    expect(isoDatePlus(today, 14)).toBe("2027-01-01");
  });
});
