import type { ReactNode } from "react";
import { attributeStateLabel, confidenceLabel, enabledLabel, severityLabel, statusLabel } from "@/lib/format";
import type { Confidence, FindingStatus, Severity } from "@/lib/types";
import { cn } from "./cn";

export type Tone = "neutral" | "accent" | "success" | "warning" | "danger" | "info" | "outline";

const tones: Record<Tone, string> = {
  neutral: "bg-slate-100 text-slate-700 ring-slate-200",
  accent: "bg-accent-50 text-accent-800 ring-accent-200",
  success: "bg-emerald-50 text-emerald-800 ring-emerald-200",
  warning: "bg-amber-50 text-amber-900 ring-amber-200",
  danger: "bg-rose-50 text-rose-800 ring-rose-200",
  info: "bg-sky-50 text-sky-800 ring-sky-200",
  outline: "bg-white text-slate-600 ring-slate-300 border-dashed",
};

export function Badge({ tone = "neutral", children, className, title }: { tone?: Tone; children: ReactNode; className?: string; title?: string }) {
  return (
    <span title={title} className={cn("inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset whitespace-nowrap", tones[tone], className)}>
      {children}
    </span>
  );
}

/** Severity styling shared by badges, charts and legends. */
export const SEVERITY_STYLES: Record<Severity, { badge: string; mark: string }> = {
  critical: { badge: "bg-rose-50 text-rose-900 ring-rose-300", mark: "bg-sev-critical" },
  high: { badge: "bg-orange-50 text-orange-900 ring-orange-300", mark: "bg-sev-high" },
  medium: { badge: "bg-amber-50 text-amber-900 ring-amber-300", mark: "bg-sev-medium" },
  low: { badge: "bg-blue-50 text-blue-900 ring-blue-300", mark: "bg-sev-low" },
  informational: { badge: "bg-slate-100 text-slate-700 ring-slate-300", mark: "bg-sev-informational" },
};

export function SeverityMark({ severity, className }: { severity: Severity; className?: string }) {
  return <span aria-hidden="true" className={cn("sev-mark inline-block h-2 w-2 shrink-0 rounded-sm", SEVERITY_STYLES[severity]?.mark ?? "bg-slate-400", className)} />;
}

/** Severity is always conveyed by its text label; the colour mark is supplementary. */
export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const style = SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.informational;
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold ring-1 ring-inset whitespace-nowrap", style.badge, className)}>
      <SeverityMark severity={severity} />
      {severityLabel(severity)}
    </span>
  );
}

const statusTone: Record<FindingStatus, Tone> = {
  open: "warning",
  under_investigation: "info",
  accepted_risk: "neutral",
  resolved: "success",
};

export function StatusBadge({ status }: { status: FindingStatus }) {
  return <Badge tone={statusTone[status] ?? "neutral"}>{statusLabel(status)}</Badge>;
}

export function ConfidenceBadge({ confidence }: { confidence: Confidence }) {
  return (
    <Badge tone="outline" className="border-0">
      <span className="sr-only">Confidence: </span>
      {confidenceLabel(confidence)}
    </Badge>
  );
}

export function PrivilegedBadge({ tier }: { tier?: string | null }) {
  return (
    <Badge tone="accent" title={tier ? `Privilege tier: ${tier}` : undefined}>
      <svg aria-hidden="true" viewBox="0 0 16 16" className="h-3 w-3" fill="currentColor">
        <path d="M8 1 2.5 3v4.2c0 3.4 2.3 6.4 5.5 7.8 3.2-1.4 5.5-4.4 5.5-7.8V3L8 1Z" />
      </svg>
      Privileged{tier ? ` · ${tier}` : ""}
    </Badge>
  );
}

export function EnabledBadge({ enabled }: { enabled: boolean | null | undefined }) {
  const tone: Tone = enabled === true ? "success" : enabled === false ? "neutral" : "outline";
  return <Badge tone={tone}>{enabledLabel(enabled)}</Badge>;
}

/**
 * Attribute provenance. "Not collected" (unknown) is rendered dashed/outlined
 * with an explicit icon so it is never confused with "Empty" (collected, no value).
 */
export function AttributeStateBadge({ state }: { state: string }) {
  if (state === "not_collected") {
    return (
      <span className="inline-flex items-center gap-1 rounded-md border border-dashed border-slate-400 bg-white px-1.5 py-0.5 text-xs font-medium text-slate-600 italic whitespace-nowrap">
        <svg aria-hidden="true" viewBox="0 0 16 16" className="h-3 w-3" fill="none" stroke="currentColor" strokeWidth="1.5">
          <circle cx="8" cy="8" r="6" />
          <path d="M6.3 6.2a1.8 1.8 0 1 1 2.4 1.7c-.5.2-.7.6-.7 1.1M8 11.2v.1" strokeLinecap="round" />
        </svg>
        {attributeStateLabel(state)}
      </span>
    );
  }
  const tone: Tone = state === "present" ? "success" : state === "never" ? "info" : state === "empty" ? "warning" : "neutral";
  return <Badge tone={tone}>{attributeStateLabel(state)}</Badge>;
}
