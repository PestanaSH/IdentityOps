"use client";

import { useState, type FormEvent } from "react";
import { endpoints } from "@/lib/endpoints";
import { formatDateTime, statusLabel } from "@/lib/format";
import {
  ACCEPTANCE_DEFAULT_DAYS,
  ACCEPTANCE_MAX_DAYS,
  isoDatePlus,
  MAX_JUSTIFICATION_LENGTH,
  MAX_NOTE_LENGTH,
  MIN_JUSTIFICATION_LENGTH,
  requiresJustification,
  validateAcceptanceDate,
  validateNote,
  validateStatusChange,
} from "@/lib/findingWorkflow";
import { FINDING_STATUSES, type FindingDetail, type FindingStatus } from "@/lib/types";
import { StatusBadge } from "../ui/Badge";
import { Button } from "../ui/Button";
import { Select, TextArea, TextField } from "../ui/Form";
import { errorMessage, InlineAlert } from "../ui/States";

export function StatusForm({ finding, onUpdated }: { finding: FindingDetail; onUpdated: (f: FindingDetail) => void }) {
  const options = FINDING_STATUSES.filter((s) => s !== finding.status);
  const [next, setNext] = useState<FindingStatus | "">("");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  const [untilError, setUntilError] = useState<string | null>(null);
  const [clientError, setClientError] = useState<string | null>(null);
  const [serverError, setServerError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const needsReason = next !== "" && requiresJustification(next);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setServerError(null);
    setSuccess(null);
    if (next === "") {
      setClientError("Select the new status.");
      return;
    }
    const err = validateStatusChange(finding.status, next, reason);
    setClientError(err);
    const accepting = next === "accepted_risk";
    const dateErr = accepting ? validateAcceptanceDate(until) : null;
    setUntilError(dateErr);
    if (err || dateErr) return;
    setBusy(true);
    try {
      const updated = await endpoints.changeFindingStatus(finding.id, {
        status: next,
        reason: reason.trim() || null,
        ...(accepting && until ? { accepted_until: until } : {}),
      });
      onUpdated(updated);
      setSuccess(`Status changed to ${statusLabel(next)}.`);
      setNext("");
      setReason("");
      setUntil("");
    } catch (ex) {
      setServerError(errorMessage(ex));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-3" noValidate>
      <p className="flex items-center gap-2 text-sm text-slate-600">
        Current status: <StatusBadge status={finding.status} />
        {finding.status === "accepted_risk" && finding.accepted_until ? (
          <span className="text-xs text-slate-500">expires {formatDateTime(finding.accepted_until)}</span>
        ) : null}
      </p>
      <Select
        label="New status"
        placeholder="Select a status…"
        value={next}
        onChange={(v) => {
          setNext(v as FindingStatus | "");
          setClientError(null);
        }}
        options={options.map((s) => ({ value: s, label: statusLabel(s) }))}
      />
      <TextArea
        label={needsReason ? `Justification (required, at least ${MIN_JUSTIFICATION_LENGTH} characters)` : "Justification (optional)"}
        value={reason}
        maxLength={MAX_JUSTIFICATION_LENGTH}
        required={needsReason}
        onChange={(e) => {
          setReason(e.target.value);
          setClientError(null);
        }}
        error={clientError}
        hint={needsReason ? `${reason.trim().length}/${MIN_JUSTIFICATION_LENGTH} characters minimum. Explain why this is accepted or how it was resolved.` : "Recorded in the status history."}
      />
      {next === "accepted_risk" ? (
        <TextField
          type="date"
          label="Accepted until (optional)"
          value={until}
          min={isoDatePlus(new Date(), 1)}
          max={isoDatePlus(new Date(), ACCEPTANCE_MAX_DAYS)}
          onChange={(e) => {
            setUntil(e.target.value);
            setUntilError(null);
          }}
          error={untilError}
          hint={`Last day the acceptance is valid. Defaults to ${ACCEPTANCE_DEFAULT_DAYS} days; at most ${ACCEPTANCE_MAX_DAYS}. When it lapses the finding reopens for review.`}
        />
      ) : null}
      {serverError ? <InlineAlert>{serverError}</InlineAlert> : null}
      {success ? <InlineAlert tone="success">{success}</InlineAlert> : null}
      <Button type="submit" variant="primary" loading={busy}>
        Update status
      </Button>
    </form>
  );
}

export function Notes({ finding, canAdd, onUpdated }: { finding: FindingDetail; canAdd: boolean; onUpdated: (f: FindingDetail) => void }) {
  const [body, setBody] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [serverError, setServerError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const notes = [...(finding.notes ?? [])].sort((a, b) => a.created_at.localeCompare(b.created_at));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setServerError(null);
    const err = validateNote(body);
    setError(err);
    if (err) return;
    setBusy(true);
    try {
      onUpdated(await endpoints.addFindingNote(finding.id, body.trim()));
      setBody("");
    } catch (ex) {
      setServerError(errorMessage(ex));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      {notes.length === 0 ? (
        <p className="text-sm text-slate-600">No investigation notes yet.</p>
      ) : (
        <ul className="space-y-3">
          {notes.map((n) => (
            <li key={n.id} className="rounded-md border border-slate-200 bg-slate-50/60 p-3">
              <p className="text-xs text-slate-500">
                <span className="font-medium text-slate-700">{n.author_name ?? "Unknown author"}</span> · <span className="tabular">{formatDateTime(n.created_at)}</span>
              </p>
              <p className="mt-1 text-sm break-words whitespace-pre-wrap text-slate-900">{n.body}</p>
            </li>
          ))}
        </ul>
      )}
      {canAdd ? (
        <form onSubmit={submit} className="space-y-2" noValidate>
          <TextArea label="Add a note" value={body} maxLength={MAX_NOTE_LENGTH} onChange={(e) => setBody(e.target.value)} error={error} placeholder="What did you check? Who did you contact?" />
          {serverError ? <InlineAlert>{serverError}</InlineAlert> : null}
          <Button type="submit" loading={busy}>
            Add note
          </Button>
        </form>
      ) : (
        <p className="text-xs text-slate-500">Your role can read notes but not add them.</p>
      )}
    </div>
  );
}

export function History({ finding }: { finding: FindingDetail }) {
  const history = [...(finding.history ?? [])].sort((a, b) => b.changed_at.localeCompare(a.changed_at));
  if (history.length === 0) return <p className="text-sm text-slate-600">The status has not changed since detection ({formatDateTime(finding.detected_at)}).</p>;
  return (
    <ol className="relative space-y-4 border-l border-slate-200 pl-5">
      {history.map((h) => (
        <li key={h.id} className="relative">
          <span aria-hidden="true" className="absolute top-1.5 -left-[1.6rem] h-2.5 w-2.5 rounded-full border-2 border-white bg-accent-600" />
          <p className="flex flex-wrap items-center gap-1.5 text-sm text-slate-900">
            {h.from_status ? <StatusBadge status={h.from_status} /> : <span className="text-slate-500">Detected</span>}
            <span aria-hidden="true" className="text-slate-400">
              →
            </span>
            <span className="sr-only">changed to</span>
            <StatusBadge status={h.to_status} />
          </p>
          <p className="mt-1 text-xs text-slate-500">
            <span className="font-medium text-slate-700">{h.changed_by_name ?? "System"}</span> · <span className="tabular">{formatDateTime(h.changed_at)}</span>
          </p>
          {h.reason ? <p className="mt-1 text-sm break-words whitespace-pre-wrap text-slate-700">{h.reason}</p> : null}
        </li>
      ))}
    </ol>
  );
}
