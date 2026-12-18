import { confidenceLabel, isSeverity, severityLabel } from "@/lib/format";
import type { FindingDetail } from "@/lib/types";
import { Badge, SeverityBadge } from "../ui/Badge";

function SeverityText({ value }: { value: unknown }) {
  if (isSeverity(value)) return <SeverityBadge severity={value} />;
  return <span>{value === undefined || value === null ? "—" : severityLabel(String(value))}</span>;
}

/** "Why this severity": explains score_breakdown step by step. */
export function ScorePanel({ finding }: { finding: FindingDetail }) {
  const b = finding.score_breakdown ?? {};
  const adjustments = Array.isArray(b.adjustments) ? b.adjustments : [];
  return (
    <div className="space-y-4 text-sm">
      <ol className="space-y-3">
        <li className="flex flex-wrap items-center gap-2">
          <span className="w-40 shrink-0 text-slate-500">1. Rule base severity</span>
          <SeverityText value={b.base_severity} />
        </li>
        <li>
          <div className="flex flex-wrap items-start gap-2">
            <span className="w-40 shrink-0 text-slate-500">2. Adjustments</span>
            {adjustments.length === 0 ? (
              <span className="text-slate-700">None. The base severity applies.</span>
            ) : (
              <ul className="min-w-0 flex-1 space-y-1.5">
                {adjustments.map((a, i) => (
                  <li key={i} className="flex flex-wrap items-start gap-2">
                    <Badge tone={typeof a.levels === "number" && a.levels < 0 ? "success" : "warning"}>
                      {typeof a.levels === "number" ? `${a.levels > 0 ? "+" : ""}${a.levels} level${Math.abs(a.levels) === 1 ? "" : "s"}` : "Adjustment"}
                    </Badge>
                    <span className="min-w-0 flex-1 break-words text-slate-700">{a.reason ?? "No reason recorded"}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </li>
        <li className="flex flex-wrap items-center gap-2">
          <span className="w-40 shrink-0 text-slate-500">3. Final severity</span>
          <SeverityText value={b.final_severity ?? finding.severity} />
          {typeof b.severity_weight === "number" ? <span className="tabular text-slate-600">weight {b.severity_weight}</span> : null}
        </li>
        <li className="flex flex-wrap items-center gap-2">
          <span className="w-40 shrink-0 text-slate-500">4. Confidence</span>
          <span className="text-slate-900">{b.confidence ? confidenceLabel(String(b.confidence)) : "—"}</span>
          {typeof b.confidence_factor === "number" ? <span className="tabular text-slate-600">factor × {b.confidence_factor}</span> : null}
        </li>
      </ol>
      <div className="rounded-md border border-slate-200 bg-slate-50 px-3 py-2">
        <p className="tabular text-slate-900">
          {typeof b.severity_weight === "number" && typeof b.confidence_factor === "number" ? (
            <>
              {b.severity_weight} × {b.confidence_factor} = <span className="font-semibold">{finding.score}</span>
            </>
          ) : (
            <>
              Score <span className="font-semibold">{finding.score}</span>
            </>
          )}
        </p>
        {b.formula ? <p className="mt-0.5 font-mono text-xs text-slate-600">{String(b.formula)}</p> : null}
      </div>
      <p className="text-xs text-slate-500">Severity and score are a transparent prioritisation aid derived from documented rule conditions, not a certified risk metric.</p>
    </div>
  );
}
