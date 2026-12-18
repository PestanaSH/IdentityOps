/** URL query-string state helpers (pure, so they can be unit-tested). */

type Params = Pick<URLSearchParams, "get" | "getAll">;

export function getString(sp: Params, key: string): string {
  return sp.get(key) ?? "";
}

export function getEnum<T extends string>(sp: Params, key: string, allowed: readonly T[]): T | undefined {
  const v = sp.get(key);
  return v !== null && (allowed as readonly string[]).includes(v) ? (v as T) : undefined;
}

/** Multi-value param, filtered to allowed values and de-duplicated, preserving the canonical order. */
export function getEnumList<T extends string>(sp: Params, key: string, allowed: readonly T[]): T[] {
  const set = new Set(sp.getAll(key).flatMap((v) => v.split(",")));
  return allowed.filter((a) => set.has(a));
}

/** `"true"`/`"false"` → boolean, anything else → undefined. */
export function getBool(sp: Params, key: string): boolean | undefined {
  const v = sp.get(key);
  if (v === "true") return true;
  if (v === "false") return false;
  return undefined;
}

export function getPage(sp: Params, key = "page"): number {
  const n = Number.parseInt(sp.get(key) ?? "", 10);
  return Number.isFinite(n) && n >= 1 ? n : 1;
}

export type QueryPatch = Record<string, string | number | boolean | readonly string[] | null | undefined>;

/**
 * Apply a patch to current params. `null`/`undefined`/`""`/`[]` remove the key.
 * Any change other than `page` resets pagination to page 1.
 */
export function mergeQuery(current: URLSearchParams, patch: QueryPatch): URLSearchParams {
  const next = new URLSearchParams(current.toString());
  let resetPage = false;
  for (const [key, value] of Object.entries(patch)) {
    next.delete(key);
    if (key !== "page") resetPage = true;
    if (value === null || value === undefined || value === "") continue;
    if (Array.isArray(value)) {
      for (const v of value) next.append(key, v);
    } else {
      next.set(key, String(value));
    }
  }
  if (resetPage) next.delete("page");
  if (next.get("page") === "1") next.delete("page");
  return next;
}

export function toQueryString(sp: URLSearchParams): string {
  const s = sp.toString();
  return s ? `?${s}` : "";
}
