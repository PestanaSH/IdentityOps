import { describe, expect, it } from "vitest";
import {
  accountLabel,
  categoryLabel,
  daysSince,
  enabledLabel,
  formatDate,
  formatDateTime,
  formatNumber,
  formatPath,
  formatPercent,
  formatRelativeDays,
  formatScore,
  humanize,
  normalizeSeverityCounts,
  severityLabel,
  severityRank,
  shortenDn,
  splitDn,
  statusLabel,
} from "../format";
import { niceTicks } from "../chart";

describe("dates", () => {
  it("formats in a locale-neutral UTC form", () => {
    expect(formatDate("2026-12-17T15:54:18Z")).toBe("2026-12-17");
    expect(formatDateTime("2026-12-17T05:04:18.123Z")).toBe("2026-12-17 05:04 UTC");
    expect(formatDateTime("2026-12-17T23:30:00-02:00")).toBe("2026-12-18 01:30 UTC");
  });

  it("returns a fallback for null or invalid values", () => {
    expect(formatDate(null)).toBe("—");
    expect(formatDateTime("not a date")).toBe("—");
    expect(formatDate(undefined, "never")).toBe("never");
  });

  it("computes relative days", () => {
    const now = new Date("2026-12-17T12:00:00Z");
    expect(daysSince("2025-11-02T13:22:18Z", now)).toBe(409);
    expect(formatRelativeDays("2026-12-17T01:00:00Z", now)).toBe("today");
    expect(formatRelativeDays("2026-12-16T01:00:00Z", now)).toBe("yesterday");
    expect(formatRelativeDays("2026-12-07T12:00:00Z", now)).toBe("10 days ago");
    expect(formatRelativeDays("2026-12-27T12:00:00Z", now)).toBe("in 10 days");
    expect(formatRelativeDays(null, now)).toBe("");
  });
});

describe("numbers", () => {
  it("formats counts, scores and percentages", () => {
    expect(formatNumber(1234567)).toBe("1,234,567");
    expect(formatNumber(null)).toBe("—");
    expect(formatScore(75)).toBe("75");
    expect(formatScore(62.5)).toBe("62.5");
    expect(formatScore(33.333)).toBe("33.3");
    expect(formatPercent(1, 3)).toBe("33%");
    expect(formatPercent(1, 0)).toBe("0%");
  });

  it("produces clean integer axis ticks", () => {
    expect(niceTicks(98)).toEqual([0, 25, 50, 75, 100]);
    expect(niceTicks(3)).toEqual([0, 1, 2, 3]);
    expect(niceTicks(1)).toEqual([0, 1]);
    expect(niceTicks(0)).toEqual([0, 1]);
  });
});

describe("distinguished names", () => {
  it("splits on unescaped commas only", () => {
    expect(splitDn("CN=Doe\\, John,OU=Users,DC=x")).toEqual(["CN=Doe\\, John", "OU=Users", "DC=x"]);
  });

  it("shortens an OU from the top down without DC components", () => {
    expect(shortenDn("OU=Admin Accounts,OU=Corp,DC=northbridge,DC=example")).toBe("Corp / Admin Accounts");
    expect(shortenDn("CN=Users,DC=northbridge,DC=example")).toBe("Users");
    expect(shortenDn("DC=northbridge,DC=example")).toBe("northbridge.example");
    expect(shortenDn("OU=R\\, D,DC=x")).toBe("R, D");
    expect(shortenDn(null)).toBe("—");
  });

  it("renders privileged group paths with a chevron separator", () => {
    expect(formatPath(["Domain Admins", "Administrators"])).toBe("Domain Admins › Administrators");
    expect(formatPath(["A", "B", "C"])).toBe("A › B › C");
  });
});

describe("labels", () => {
  it("humanizes keys", () => {
    expect(humanize("days_since_last_logon")).toBe("Days since last logon");
    expect(humanize("matchedByNameOnly")).toBe("Matched by name only");
  });

  it("maps enums to labels with a humanized fallback", () => {
    expect(severityLabel("critical")).toBe("Critical");
    expect(statusLabel("under_investigation")).toBe("Under investigation");
    expect(categoryLabel("privileged_access")).toBe("Privileged access");
    expect(categoryLabel("brand_new_category")).toBe("Brand new category");
    expect(severityLabel(null)).toBe("—");
  });

  it("orders and fills severity counts", () => {
    expect(normalizeSeverityCounts([{ key: "low", count: 3 }, { key: "critical", count: 1 }])).toEqual([
      { key: "critical", count: 1 },
      { key: "high", count: 0 },
      { key: "medium", count: 0 },
      { key: "low", count: 3 },
      { key: "informational", count: 0 },
    ]);
    expect(severityRank("critical")).toBeLessThan(severityRank("low"));
    expect(severityRank("bogus")).toBe(5);
  });

  it("labels accounts and enabled state", () => {
    expect(accountLabel("Ana Yilmaz", "ayilmaz")).toBe("Ana Yilmaz");
    expect(accountLabel("  ", "ayilmaz")).toBe("ayilmaz");
    expect(enabledLabel(true)).toBe("Enabled");
    expect(enabledLabel(false)).toBe("Disabled");
    expect(enabledLabel(null)).toBe("Unknown");
  });
});
