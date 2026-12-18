import { isApiError } from "./api";

/** Mirrors the server pattern for LoginRequest.tenant_slug. */
export const TENANT_SLUG_PATTERN = /^[a-z0-9-]{1,64}$/;
export const TENANT_SLUG_HELP =
  "Use the organisation ID, not its display name: lowercase letters, numbers and hyphens (for example: northbridge).";

/** Normalise the optional organisation field (trim + lowercase). Returns "" when blank. */
export function normalizeTenantSlug(value: string): string {
  return value.trim().toLowerCase();
}

/** Returns an error message for an invalid organisation ID, or null (blank is valid: it is optional). */
export function validateTenantSlug(value: string): string | null {
  const v = normalizeTenantSlug(value);
  return v === "" || TENANT_SLUG_PATTERN.test(v) ? null : TENANT_SLUG_HELP;
}

function mentionsField(details: unknown, field: string): boolean {
  return Array.isArray(details) && details.some((d) => Array.isArray(d?.loc) && d.loc.includes(field));
}

/** Map login failures to user-facing text. 401 stays generic so it does not reveal which field was wrong. */
export function loginErrorMessage(e: unknown): string {
  if (isApiError(e)) {
    if (e.status === 401 || e.status === 403) return "Sign-in failed. Check your email, password and organisation, then try again.";
    if (e.status === 429) return "Too many sign-in attempts. Please wait a few minutes before trying again.";
    if (e.status === 422) {
      if (mentionsField(e.details, "tenant_slug")) return TENANT_SLUG_HELP;
      return "Enter a valid email address and password.";
    }
    if (e.status === 0) return e.message;
  }
  return "Sign-in is temporarily unavailable. Please try again shortly.";
}
