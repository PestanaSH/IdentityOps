import Link from "next/link";
import { categoryLabel, formatDate, formatScore, statusLabel } from "@/lib/format";
import type { FindingBrief } from "@/lib/types";
import { SeverityBadge } from "../ui/Badge";

/** Compact ranked list of findings (Overview "Top priorities", reports). */
export function FindingList({ findings, label, showDate }: { findings: FindingBrief[]; label: string; showDate?: boolean }) {
  return (
    <ol aria-label={label} className="divide-y divide-slate-100">
      {findings.map((f) => (
        <li key={f.id}>
          <Link href={`/findings/${f.id}`} className="flex items-start gap-3 px-5 py-3 hover:bg-slate-50">
            <div className="w-28 shrink-0 pt-0.5">
              <SeverityBadge severity={f.severity} />
            </div>
            <div className="min-w-0 flex-1">
              <p className="text-sm font-medium break-words text-slate-900">{f.title}</p>
              <p className="mt-0.5 text-xs break-words text-slate-600">
                <span className="font-medium text-slate-700">{f.object_label}</span>
                <span aria-hidden="true"> · </span>
                <span className="font-mono">{f.rule_id}</span>
                <span aria-hidden="true"> · </span>
                {categoryLabel(f.category)}
                <span aria-hidden="true"> · </span>
                {statusLabel(f.status)}
                {showDate ? (
                  <>
                    <span aria-hidden="true"> · </span>
                    {formatDate(f.detected_at)}
                  </>
                ) : null}
              </p>
            </div>
            <div className="shrink-0 text-right">
              <p className="tabular text-sm font-semibold text-slate-900">{formatScore(f.score)}</p>
              <p className="text-xs text-slate-500">score</p>
            </div>
          </Link>
        </li>
      ))}
    </ol>
  );
}
