"use client";

import { useEffect, useRef, useState } from "react";
import { waitForAssessment } from "@/lib/assessmentJobs";
import { endpoints } from "@/lib/endpoints";
import { can } from "@/lib/permissions";
import { useSession } from "@/lib/session";
import { Button } from "../ui/Button";
import { errorMessage, InlineAlert } from "../ui/States";

/** Admin-only action. Rendered as nothing for other roles (the backend enforces it too). */
export function RunDemoButton({ onDone, variant = "primary" }: { onDone?: () => void; variant?: "primary" | "secondary" }) {
  const { me, refreshLatestAssessment } = useSession();
  const [phase, setPhase] = useState<"idle" | "submitting" | "processing">("idle");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  useEffect(() => () => abortRef.current?.abort(), []);
  if (!can.runDemoAssessment(me.role)) return null;

  const run = async () => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setPhase("submitting");
    setError(null);
    setDone(null);
    try {
      const queued = await endpoints.runDemoAssessment();
      setPhase("processing");
      refreshLatestAssessment();
      onDone?.();
      const a = await waitForAssessment(queued.id, { signal: ctrl.signal });
      if (a.status === "failed") setError(`Demo assessment failed: ${a.error_message ?? "unknown error"}`);
      else setDone(`Demo assessment "${a.name}" completed.`);
      refreshLatestAssessment();
      onDone?.();
    } catch (e) {
      if (!ctrl.signal.aborted) setError(errorMessage(e));
    } finally {
      if (!ctrl.signal.aborted) setPhase("idle");
    }
  };

  const label = phase === "submitting" ? "Starting…" : phase === "processing" ? "Processing demo assessment…" : "Run demo assessment";
  return (
    <div className="flex flex-col items-start gap-2">
      <Button variant={variant} onClick={run} loading={phase !== "idle"}>
        {label}
      </Button>
      <div aria-live="polite">
        {error ? <InlineAlert>{error}</InlineAlert> : null}
        {done ? <InlineAlert tone="success">{done}</InlineAlert> : null}
      </div>
    </div>
  );
}
