/** Finding status workflow rules, mirroring the server (app/services/findings.py). */
import type { FindingStatus } from "./types";

export const JUSTIFICATION_REQUIRED: ReadonlySet<FindingStatus> = new Set(["accepted_risk", "resolved"]);
export const MIN_JUSTIFICATION_LENGTH = 10;
export const MAX_JUSTIFICATION_LENGTH = 2000;
export const MAX_NOTE_LENGTH = 5000;

export function requiresJustification(status: FindingStatus): boolean {
  return JUSTIFICATION_REQUIRED.has(status);
}

/**
 * Validate a status change before sending it. Returns an error message or null.
 * The client trims whitespace before counting (slightly stricter than the server)
 * so that a justification of blanks is never accepted.
 */
export function validateStatusChange(current: FindingStatus, next: FindingStatus, reason: string): string | null {
  if (next === current) return "Select a status different from the current one.";
  const trimmed = reason.trim();
  if (trimmed.length > MAX_JUSTIFICATION_LENGTH) {
    return `The justification must be at most ${MAX_JUSTIFICATION_LENGTH} characters.`;
  }
  if (requiresJustification(next) && trimmed.length < MIN_JUSTIFICATION_LENGTH) {
    return `A justification of at least ${MIN_JUSTIFICATION_LENGTH} characters is required for this status.`;
  }
  return null;
}

/** Mirrors ACCEPTANCE_DEFAULT_DAYS / ACCEPTANCE_MAX_DAYS server defaults (the server is authoritative). */
export const ACCEPTANCE_DEFAULT_DAYS = 90;
export const ACCEPTANCE_MAX_DAYS = 365;

/** YYYY-MM-DD for a UTC date `days` after `from`. */
export function isoDatePlus(from: Date, days: number): string {
  const d = new Date(Date.UTC(from.getUTCFullYear(), from.getUTCMonth(), from.getUTCDate() + days));
  return d.toISOString().slice(0, 10);
}

/** Validate an optional acceptance end date (empty = server default). Returns an error message or null. */
export function validateAcceptanceDate(value: string, today: Date = new Date()): string | null {
  if (!value) return null;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return "Enter a valid date.";
  if (value <= isoDatePlus(today, 0)) return "The acceptance must end after today.";
  if (value > isoDatePlus(today, ACCEPTANCE_MAX_DAYS)) return `The acceptance can last at most ${ACCEPTANCE_MAX_DAYS} days.`;
  return null;
}

export function validateNote(body: string): string | null {
  const trimmed = body.trim();
  if (trimmed.length === 0) return "The note cannot be empty.";
  if (trimmed.length > MAX_NOTE_LENGTH) return `The note must be at most ${MAX_NOTE_LENGTH} characters.`;
  return null;
}

export const MIN_MEMBER_PASSWORD_LENGTH = 12;

export function validateNewMember(input: { email: string; fullName: string; password: string }): Record<string, string> {
  const errors: Record<string, string> = {};
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input.email.trim())) errors.email = "Enter a valid email address.";
  if (!input.fullName.trim()) errors.fullName = "Enter the member's full name.";
  else if (input.fullName.trim().length > 200) errors.fullName = "The name must be at most 200 characters.";
  if (input.password.length < MIN_MEMBER_PASSWORD_LENGTH) {
    errors.password = `The initial password must be at least ${MIN_MEMBER_PASSWORD_LENGTH} characters.`;
  } else if (input.password.length > 256) {
    errors.password = "The initial password must be at most 256 characters.";
  }
  return errors;
}
