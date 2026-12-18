import Link from "next/link";
import type { ReactNode } from "react";
import { formatNumber } from "@/lib/format";
import { cn } from "./cn";

export function StatCard({ label, value, hint, href, emphasis }: { label: string; value: number | null | undefined; hint?: ReactNode; href?: string; emphasis?: boolean }) {
  const body = (
    <>
      <p className="text-sm font-medium text-slate-600">{label}</p>
      <p className={cn("mt-1 text-3xl font-semibold tracking-tight", emphasis ? "text-accent-700" : "text-slate-900")}>{formatNumber(value)}</p>
      {hint ? <p className="mt-1 text-xs text-slate-500">{hint}</p> : null}
    </>
  );
  const cls = "block rounded-lg border border-slate-200 bg-white px-4 py-4 shadow-sm";
  return href ? (
    <Link href={href} className={cn(cls, "hover:border-accent-200 hover:bg-accent-50/40")}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}
