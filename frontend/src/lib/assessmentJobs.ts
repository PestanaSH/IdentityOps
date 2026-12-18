/** Assessments are processed in the background (POST returns 202). Poll until they finish. */
import { endpoints } from "./endpoints";
import type { AssessmentOut } from "./types";

export interface WaitOptions {
  signal?: AbortSignal;
  /** Give up after this long (the assessment keeps processing server-side). Default 10 minutes. */
  timeoutMs?: number;
  /** Injectable for tests. */
  sleep?: (ms: number) => Promise<void>;
  fetch?: (id: string, signal?: AbortSignal) => Promise<AssessmentOut>;
}

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Resolves with the assessment once it is `completed` or `failed`; rejects on timeout or abort. */
export async function waitForAssessment(id: string, opts: WaitOptions = {}): Promise<AssessmentOut> {
  const sleep = opts.sleep ?? defaultSleep;
  const fetchOne = opts.fetch ?? endpoints.assessment;
  const deadline = Date.now() + (opts.timeoutMs ?? 10 * 60_000);
  let delay = 500;
  for (;;) {
    if (opts.signal?.aborted) throw new DOMException("Aborted", "AbortError");
    const a = await fetchOne(id, opts.signal);
    if (a.status !== "processing") return a;
    if (Date.now() > deadline) throw new Error("The assessment is still processing. Check the Assessments page later.");
    await sleep(delay);
    delay = Math.min(delay * 1.5, 5_000); // gentle backoff
  }
}
