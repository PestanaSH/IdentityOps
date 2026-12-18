"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { endpoints } from "./endpoints";
import type { AssessmentOut, MeResponse } from "./types";

interface SessionValue {
  me: MeResponse;
  /** Latest COMPLETED assessment, i.e. what dashboards show (null if none yet, undefined while loading). */
  latestAssessment: AssessmentOut | null | undefined;
  /** Assessment currently being processed in the background, if any. */
  inProgressAssessment: AssessmentOut | null;
  refreshLatestAssessment: () => void;
}

const SessionContext = createContext<SessionValue | null>(null);
const IN_PROGRESS_POLL_MS = 4_000;

export function SessionProvider({ me, children }: { me: MeResponse; children: ReactNode }) {
  const [latestAssessment, setLatest] = useState<AssessmentOut | null | undefined>(undefined);
  const [inProgress, setInProgress] = useState<AssessmentOut | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    const ctrl = new AbortController();
    endpoints
      .latestAssessments(ctrl.signal)
      .then((l) => {
        setLatest(l.completed);
        setInProgress(l.in_progress);
      })
      .catch(() => {
        /* the banner is best-effort; pages report their own errors */
      });
    return () => ctrl.abort();
  }, [tick]);

  // While an assessment is processing, re-check periodically so the shell updates when it completes.
  useEffect(() => {
    if (!inProgress) return;
    const t = setTimeout(() => setTick((n) => n + 1), IN_PROGRESS_POLL_MS);
    return () => clearTimeout(t);
  }, [inProgress, tick]);

  const refreshLatestAssessment = useCallback(() => setTick((t) => t + 1), []);
  const value = useMemo(
    () => ({ me, latestAssessment, inProgressAssessment: inProgress, refreshLatestAssessment }),
    [me, latestAssessment, inProgress, refreshLatestAssessment],
  );
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const ctx = useContext(SessionContext);
  if (!ctx) throw new Error("useSession must be used inside <SessionProvider>");
  return ctx;
}
