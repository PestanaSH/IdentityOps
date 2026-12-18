/** Helpers to classify free-form evidence values for readable rendering. */

export type EvidenceKind = "empty" | "boolean" | "number" | "string" | "path" | "state" | "primitive-list" | "object-list" | "object";

export interface StateValue {
  state: string;
  value?: unknown;
}

export function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** `{state: "present", value: ...}` provenance wrapper emitted by the detection engine. */
export function isStateValue(v: unknown): v is StateValue {
  if (!isPlainObject(v) || typeof v.state !== "string") return false;
  return Object.keys(v).every((k) => k === "state" || k === "value");
}

/** Privileged group nesting path: a non-empty array of strings stored under a `path` key. */
export function isPathArray(key: string | undefined, v: unknown): v is string[] {
  return key === "path" && Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === "string");
}

export function classifyEvidence(key: string | undefined, v: unknown): EvidenceKind {
  if (v === null || v === undefined || v === "") return "empty";
  if (typeof v === "boolean") return "boolean";
  if (typeof v === "number") return "number";
  if (typeof v === "string") return "string";
  if (isPathArray(key, v)) return "path";
  if (Array.isArray(v)) {
    if (v.length === 0) return "empty";
    return v.every((x) => x === null || ["string", "number", "boolean"].includes(typeof x)) ? "primitive-list" : "object-list";
  }
  if (isStateValue(v)) return "state";
  if (isPlainObject(v)) return Object.keys(v).length === 0 ? "empty" : "object";
  return "string";
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/;
export function looksLikeIsoDate(v: unknown): v is string {
  return typeof v === "string" && ISO_DATE.test(v);
}

/** Title for an element of an object list (e.g. a privileged group entry). */
export function objectListItemTitle(item: unknown, index: number): string {
  if (isPlainObject(item)) {
    for (const k of ["name", "rule_id", "sam_account_name", "id"]) {
      if (typeof item[k] === "string" && item[k]) return item[k] as string;
    }
  }
  return `Item ${index + 1}`;
}
