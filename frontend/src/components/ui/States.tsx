import type { ReactNode } from "react";
import { isApiError } from "@/lib/api";
import { Button } from "./Button";
import { cn } from "./cn";

export function EmptyState({ title, description, action, className }: { title: string; description?: ReactNode; action?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-col items-center justify-center rounded-lg border border-dashed border-slate-300 bg-white px-6 py-12 text-center", className)}>
      <svg aria-hidden="true" viewBox="0 0 24 24" className="h-8 w-8 text-slate-400" fill="none" stroke="currentColor" strokeWidth="1.5">
        <path d="M3 7h18M3 12h18M3 17h10" strokeLinecap="round" />
      </svg>
      <h3 className="mt-3 text-sm font-semibold text-slate-900">{title}</h3>
      {description ? <div className="mt-1 max-w-md text-sm text-slate-600">{description}</div> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function errorMessage(error: unknown): string {
  if (isApiError(error)) return error.message;
  if (error instanceof Error) return error.message;
  return "Something went wrong.";
}

export function ErrorState({ error, onRetry, title = "Could not load this data", className }: { error: unknown; onRetry?: () => void; title?: string; className?: string }) {
  const notFound = isApiError(error) && error.status === 404;
  const requestId = isApiError(error) ? error.requestId : null;
  return (
    <div role="alert" className={cn("rounded-lg border border-rose-200 bg-rose-50 px-5 py-4", className)}>
      <h3 className="text-sm font-semibold text-rose-900">{notFound ? "Not found" : title}</h3>
      <p className="mt-1 text-sm text-rose-800">{notFound ? "This item does not exist or is not available in your organisation." : errorMessage(error)}</p>
      {requestId ? <p className="mt-1 font-mono text-xs text-rose-700">Request ID: {requestId}</p> : null}
      {onRetry && !notFound ? (
        <Button size="sm" className="mt-3" onClick={onRetry}>
          Try again
        </Button>
      ) : null}
    </div>
  );
}

/** Inline alert for form/action errors. */
export function InlineAlert({ tone = "error", children }: { tone?: "error" | "info" | "success"; children: ReactNode }) {
  const styles = {
    error: "border-rose-200 bg-rose-50 text-rose-900",
    info: "border-sky-200 bg-sky-50 text-sky-900",
    success: "border-emerald-200 bg-emerald-50 text-emerald-900",
  }[tone];
  return (
    <div role={tone === "error" ? "alert" : "status"} className={cn("rounded-md border px-3 py-2 text-sm", styles)}>
      {children}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cn("animate-pulse rounded bg-slate-200/70", className)} />;
}

export function LoadingSkeleton({ rows = 5, label = "Loading", className }: { rows?: number; label?: string; className?: string }) {
  return (
    <div role="status" aria-live="polite" className={cn("space-y-3", className)}>
      <span className="sr-only">{label}…</span>
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className={cn("h-4", i % 3 === 2 ? "w-2/3" : "w-full")} />
      ))}
    </div>
  );
}
