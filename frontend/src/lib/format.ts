/**
 * Pure formatting helpers. Dates are shown in a locale-neutral ISO-like form
 * (YYYY-MM-DD, YYYY-MM-DD HH:mm UTC) so that every user and every export reads
 * the same value.
 */
import type { AttributeState, Confidence, FindingStatus, RiskCategory, Role, Severity } from "./types";
import { SEVERITIES } from "./types";

const EM_DASH = "—";

function parseDate(value: string | null | undefined): Date | null {
  if (!value) return null;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

const pad = (n: number) => String(n).padStart(2, "0");

/** `2026-12-17` (UTC). */
export function formatDate(value: string | null | undefined, fallback = EM_DASH): string {
  const d = parseDate(value);
  if (!d) return fallback;
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

/** `2026-12-17 15:54 UTC`. */
export function formatDateTime(value: string | null | undefined, fallback = EM_DASH): string {
  const d = parseDate(value);
  if (!d) return fallback;
  return `${formatDate(value)} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

/** Whole days between `value` and `now` (positive = in the past). */
export function daysSince(value: string | null | undefined, now: Date = new Date()): number | null {
  const d = parseDate(value);
  if (!d) return null;
  return Math.floor((now.getTime() - d.getTime()) / 86_400_000);
}

/** `410 days ago`, `today`, `in 3 days`. */
export function formatRelativeDays(value: string | null | undefined, now: Date = new Date()): string {
  const days = daysSince(value, now);
  if (days === null) return "";
  if (days === 0) return "today";
  if (days === 1) return "yesterday";
  if (days === -1) return "tomorrow";
  if (days < 0) return `in ${-days} days`;
  return `${days} days ago`;
}

const numberFormat = new Intl.NumberFormat("en-US");

/** Thousands-separated integer; `—` for null/undefined/NaN. */
export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return EM_DASH;
  return numberFormat.format(value);
}

/** Score with at most one decimal (`75`, `62.5`). */
export function formatScore(value: number | null | undefined): string {
  if (value === null || value === undefined || Number.isNaN(value)) return EM_DASH;
  return Number.isInteger(value) ? String(value) : value.toFixed(1);
}

export function formatPercent(part: number, total: number): string {
  if (!total) return "0%";
  return `${Math.round((part / total) * 100)}%`;
}

/** `snake_case` / `camelCase` → `Sentence case`. */
export function humanize(key: string): string {
  const spaced = key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .trim()
    .toLowerCase();
  if (!spaced) return key;
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

/** RDN values of a DN, respecting escaped commas (`CN=Doe\, John,OU=X`). */
export function splitDn(dn: string): string[] {
  const parts: string[] = [];
  let current = "";
  for (let i = 0; i < dn.length; i++) {
    const ch = dn[i];
    if (ch === "\\" && i + 1 < dn.length) {
      current += ch + dn[i + 1];
      i++;
    } else if (ch === ",") {
      parts.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

function rdnValue(rdn: string): string {
  const idx = rdn.indexOf("=");
  const v = idx === -1 ? rdn : rdn.slice(idx + 1);
  return v.replace(/\\(.)/g, "$1");
}

/**
 * Shorten an OU/DN for tables: drop the DC components and show the path from
 * the top, e.g. `OU=Admin Accounts,OU=Corp,DC=x,DC=y` → `Corp / Admin Accounts`.
 */
export function shortenDn(dn: string | null | undefined, fallback = EM_DASH): string {
  if (!dn) return fallback;
  const rdns = splitDn(dn).filter((r) => !/^dc=/i.test(r));
  if (rdns.length === 0) {
    const dcs = splitDn(dn).map(rdnValue);
    return dcs.join(".") || fallback;
  }
  return rdns.map(rdnValue).reverse().join(" / ");
}

/** Privileged group nesting path: `["Domain Admins","Administrators"]` → `Domain Admins › Administrators`. */
export function formatPath(path: ReadonlyArray<unknown>): string {
  return path.map((p) => String(p)).join(" › ");
}

// ---- labels -----------------------------------------------------------------

export const SEVERITY_LABELS: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
  informational: "Informational",
};

export const CONFIDENCE_LABELS: Record<Confidence, string> = {
  high: "High",
  medium: "Medium",
  low: "Low",
};

export const STATUS_LABELS: Record<FindingStatus, string> = {
  open: "Open",
  under_investigation: "Under investigation",
  accepted_risk: "Accepted risk",
  resolved: "Resolved",
};

export const CATEGORY_LABELS: Record<RiskCategory, string> = {
  account_hygiene: "Account hygiene",
  privileged_access: "Privileged access",
  governance: "Governance",
  access_sprawl: "Access sprawl",
  data_quality: "Data quality",
};

export const ROLE_LABELS: Record<Role, string> = {
  admin: "Administrator",
  analyst: "Security analyst",
  viewer: "Viewer",
};

export const ATTRIBUTE_STATE_LABELS: Record<AttributeState, string> = {
  present: "Present",
  empty: "Empty",
  never: "Never",
  not_collected: "Not collected",
};

function labelFrom<K extends string>(map: Record<K, string>, key: string | null | undefined): string {
  if (!key) return EM_DASH;
  return (map as Record<string, string>)[key] ?? humanize(key);
}

export const severityLabel = (s: string | null | undefined) => labelFrom(SEVERITY_LABELS, s);
export const confidenceLabel = (s: string | null | undefined) => labelFrom(CONFIDENCE_LABELS, s);
export const statusLabel = (s: string | null | undefined) => labelFrom(STATUS_LABELS, s);
export const categoryLabel = (s: string | null | undefined) => labelFrom(CATEGORY_LABELS, s);
export const roleLabel = (s: string | null | undefined) => labelFrom(ROLE_LABELS, s);
export const attributeStateLabel = (s: string | null | undefined) => labelFrom(ATTRIBUTE_STATE_LABELS, s);

export function isSeverity(v: unknown): v is Severity {
  return typeof v === "string" && (SEVERITIES as readonly string[]).includes(v);
}

/** Rank for ordering: critical = 0 … informational = 4; unknown last. */
export function severityRank(s: string | null | undefined): number {
  const i = s ? (SEVERITIES as readonly string[]).indexOf(s) : -1;
  return i === -1 ? SEVERITIES.length : i;
}

/** Order count rows by the canonical severity order and fill missing severities with 0. */
export function normalizeSeverityCounts(rows: ReadonlyArray<{ key: string; count: number }>): { key: Severity; count: number }[] {
  const byKey = new Map(rows.map((r) => [r.key, r.count]));
  return SEVERITIES.map((key) => ({ key, count: byKey.get(key) ?? 0 }));
}

/** Account label used in tables: display name if any, otherwise the sAMAccountName. */
export function accountLabel(displayName: string | null | undefined, sam: string): string {
  return displayName && displayName.trim() ? displayName : sam;
}

export function enabledLabel(enabled: boolean | null | undefined): string {
  if (enabled === true) return "Enabled";
  if (enabled === false) return "Disabled";
  return "Unknown";
}
