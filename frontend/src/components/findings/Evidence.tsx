import { AttributeStateBadge } from "../ui/Badge";
import { classifyEvidence, isPlainObject, looksLikeIsoDate, objectListItemTitle } from "@/lib/evidence";
import { formatDateTime, formatNumber, formatPath, humanize } from "@/lib/format";

/**
 * Readable rendering of a finding's free-form evidence. Every value is rendered
 * as React text (never HTML): evidence contains untrusted directory data.
 */
export function Evidence({ evidence }: { evidence: Record<string, unknown> }) {
  const entries = Object.entries(evidence);
  if (entries.length === 0) return <p className="text-sm text-slate-600">No evidence recorded.</p>;
  return <EvidenceObject value={evidence} depth={0} />;
}

function EvidenceObject({ value, depth }: { value: Record<string, unknown>; depth: number }) {
  // Scalars first, nested structures after, for scannability.
  const entries = Object.entries(value).sort(([ka, a], [kb, b]) => {
    const na = isPlainObject(a) || Array.isArray(a) ? 1 : 0;
    const nb = isPlainObject(b) || Array.isArray(b) ? 1 : 0;
    return na - nb || ka.localeCompare(kb);
  });
  return (
    <dl className={depth === 0 ? "divide-y divide-slate-100" : "space-y-2"}>
      {entries.map(([k, v]) => {
        const kind = classifyEvidence(k, v);
        const nested = kind === "object" || kind === "object-list";
        return (
          <div key={k} className={nested ? "py-2.5" : "grid gap-1 py-2 sm:grid-cols-[14rem_1fr] sm:gap-4"}>
            <dt className={nested ? "mb-2 text-xs font-semibold tracking-wide text-slate-500 uppercase" : "text-sm text-slate-500"}>{humanize(k)}</dt>
            <dd className={nested ? "rounded-md border border-slate-200 bg-slate-50/60 p-3" : "min-w-0 text-sm break-words text-slate-900"}>
              <EvidenceValue name={k} value={v} depth={depth + 1} />
            </dd>
          </div>
        );
      })}
    </dl>
  );
}

export function EvidenceValue({ name, value, depth }: { name?: string; value: unknown; depth: number }) {
  const kind = classifyEvidence(name, value);
  switch (kind) {
    case "empty":
      return <span className="text-slate-500">(none)</span>;
    case "boolean":
      return <span>{value ? "Yes" : "No"}</span>;
    case "number":
      return <span className="tabular">{formatNumber(value as number)}</span>;
    case "string":
      return looksLikeIsoDate(value) ? <span className="tabular">{formatDateTime(value)}</span> : <span className="whitespace-pre-wrap">{String(value)}</span>;
    case "path":
      return <span className="font-medium">{formatPath(value as string[])}</span>;
    case "state": {
      const sv = value as { state: string; value?: unknown };
      return (
        <span className="inline-flex flex-wrap items-center gap-2">
          {sv.state === "present" || sv.value !== undefined ? <EvidenceValue value={sv.value} depth={depth} /> : null}
          <AttributeStateBadge state={sv.state} />
        </span>
      );
    }
    case "primitive-list":
      return <span>{(value as unknown[]).map((x) => String(x)).join(", ")}</span>;
    case "object-list":
      return (
        <ul className="space-y-2">
          {(value as unknown[]).map((item, i) => (
            <li key={i} className="rounded border border-slate-200 bg-white p-2.5">
              <p className="mb-1 text-sm font-medium text-slate-900">{objectListItemTitle(item, i)}</p>
              {isPlainObject(item) ? <EvidenceObject value={item} depth={depth + 1} /> : <EvidenceValue value={item} depth={depth + 1} />}
            </li>
          ))}
        </ul>
      );
    case "object":
      return depth > 6 ? <span className="font-mono text-xs">{JSON.stringify(value)}</span> : <EvidenceObject value={value as Record<string, unknown>} depth={depth} />;
  }
}
