"use client";

import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useCallback, useMemo } from "react";
import { mergeQuery, toQueryString, type QueryPatch } from "./query";

/** Read/write list filters in the URL query string (shareable, back-button friendly). */
export function useQueryState() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const params = useMemo(() => new URLSearchParams(searchParams.toString()), [searchParams]);

  const update = useCallback(
    (patch: QueryPatch) => {
      const next = mergeQuery(params, patch);
      router.replace(`${pathname}${toQueryString(next)}`, { scroll: false });
    },
    [params, pathname, router],
  );

  const reset = useCallback(() => router.replace(pathname, { scroll: false }), [pathname, router]);

  return { params, update, reset, key: params.toString() };
}
