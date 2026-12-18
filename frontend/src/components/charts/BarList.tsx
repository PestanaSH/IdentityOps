import Link from "next/link";
import { formatNumber, formatPercent } from "@/lib/format";
import { cn } from "../ui/cn";

export interface BarDatum {
  key: string;
  label: string;
  count: number;
  /** Tailwind background class for the bar (e.g. severity colour). Defaults to the accent. */
  barClass?: string;
  href?: string;
}

/**
 * Horizontal bar list (hand-built, no chart library).
 * Marks: ≤ 12px thick bars, 4px rounded data end, square at the baseline.
 * Every bar carries its text label and value, so colour never carries meaning
 * alone and the list doubles as the table view.
 */
export function BarList({ data, label, total: totalProp, className }: { data: BarDatum[]; label: string; total?: number; className?: string }) {
  const max = Math.max(1, ...data.map((d) => d.count));
  const total = totalProp ?? data.reduce((s, d) => s + d.count, 0);
  return (
    <ul aria-label={label} className={cn("space-y-3", className)}>
      {data.map((d) => {
        const pct = (d.count / max) * 100;
        const text = (
          <span className="flex items-baseline justify-between gap-3 text-sm">
            <span className="truncate text-slate-700">{d.label}</span>
            <span className="tabular shrink-0 font-medium text-slate-900">
              {formatNumber(d.count)}
              <span className="ml-1 text-xs font-normal text-slate-500">{formatPercent(d.count, total)}</span>
            </span>
          </span>
        );
        return (
          <li key={d.key} title={`${d.label}: ${formatNumber(d.count)} (${formatPercent(d.count, total)})`}>
            {d.href ? (
              <Link href={d.href} className="block rounded hover:bg-slate-50">
                {text}
              </Link>
            ) : (
              text
            )}
            <div className="mt-1 h-2.5 w-full rounded-r bg-slate-100" aria-hidden="true">
              <div className={cn("sev-mark h-2.5 rounded-r", d.barClass ?? "bg-accent-600")} style={{ width: d.count > 0 ? `max(${pct}%, 3px)` : "0" }} />
            </div>
          </li>
        );
      })}
    </ul>
  );
}
