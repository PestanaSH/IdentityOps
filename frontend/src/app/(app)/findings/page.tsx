"use client";

import Link from "next/link";
import { Suspense } from "react";
import { ConfidenceBadge, SeverityBadge, SeverityMark, StatusBadge } from "@/components/ui/Badge";
import { DataTable, Pagination, type Column } from "@/components/ui/DataTable";
import { FilterBar, MultiSelect, SearchInput, Select } from "@/components/ui/Form";
import { PageHeader } from "@/components/ui/PageHeader";
import { EmptyState, ErrorState } from "@/components/ui/States";
import { endpoints } from "@/lib/endpoints";
import { categoryLabel, confidenceLabel, formatDate, formatScore, severityLabel, statusLabel } from "@/lib/format";
import { getEnum, getEnumList, getPage, getString } from "@/lib/query";
import { CONFIDENCES, FINDING_STATUSES, RISK_CATEGORIES, SEVERITIES, type FindingBrief, type Severity } from "@/lib/types";
import { useApi } from "@/lib/useApi";
import { useQueryState } from "@/lib/useQueryState";

const PAGE_SIZE = 25;
const SORTS = ["score", "severity", "detected", "account"] as const;
const SORT_LABELS: Record<(typeof SORTS)[number], string> = { score: "Score", severity: "Severity", detected: "Detection date", account: "Account" };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export default function FindingsPage() {
  return (
    <>
      <PageHeader
        title="Risk Findings"
        description="Explainable findings to investigate. A finding is an item that needs review, not proof that an account has been misused."
      />
      <Suspense fallback={null}>
        <FindingsView />
      </Suspense>
    </>
  );
}

function FindingsView() {
  const { params, update, reset, key } = useQueryState();
  const severity = getEnumList(params, "severity", SEVERITIES);
  const category = getEnumList(params, "category", RISK_CATEGORIES);
  const status = getEnumList(params, "status", FINDING_STATUSES);
  const confidence = getEnumList(params, "confidence", CONFIDENCES);
  const ruleId = getString(params, "rule_id");
  const identityParam = getString(params, "identity_id");
  const identityId = UUID.test(identityParam) ? identityParam : "";
  const q = getString(params, "q");
  const sort = getEnum(params, "sort", SORTS) ?? "score";
  const page = getPage(params);

  const rules = useApi("rules", (signal) => endpoints.rules(signal));
  const list = useApi(`findings?${key}`, (signal) =>
    endpoints.findings(
      { severity, category, status, confidence, rule_id: ruleId, identity_id: identityId || undefined, q, sort, page, page_size: PAGE_SIZE },
      signal,
    ),
  );

  const active = [severity.length, category.length, status.length, confidence.length, ruleId, identityId, q].filter((v) => v !== 0 && v !== "").length;

  const columns: Column<FindingBrief>[] = [
    { key: "severity", header: "Severity", render: (f) => <SeverityBadge severity={f.severity} /> },
    { key: "score", header: "Score", align: "right", render: (f) => <span className="font-semibold">{formatScore(f.score)}</span> },
    {
      key: "title",
      header: "Finding",
      render: (f) => (
        <div className="min-w-0">
          <Link href={`/findings/${f.id}`} className="font-medium break-words text-accent-700 hover:underline">
            {f.title}
          </Link>
          <p className="text-xs text-slate-500">
            <span className="font-mono">{f.rule_id}</span> · {categoryLabel(f.category)}
          </p>
        </div>
      ),
    },
    {
      key: "account",
      header: "Account",
      hideBelow: "md",
      render: (f) =>
        f.identity_id ? (
          <Link href={`/identities/${f.identity_id}`} className="break-words text-slate-800 hover:text-accent-700 hover:underline">
            {f.object_label}
          </Link>
        ) : (
          <span className="break-words">{f.object_label}</span>
        ),
    },
    { key: "confidence", header: "Confidence", hideBelow: "lg", render: (f) => <ConfidenceBadge confidence={f.confidence} /> },
    { key: "status", header: "Status", render: (f) => <StatusBadge status={f.status} /> },
    { key: "detected", header: "Detected", hideBelow: "xl", render: (f) => <span className="tabular">{formatDate(f.detected_at)}</span> },
  ];

  return (
    <>
      <FilterBar onReset={reset} activeCount={active}>
        <SearchInput className="sm:col-span-2" label="Search" placeholder="Title or account…" value={q} onChange={(v) => update({ q: v })} />
        <MultiSelect
          label="Severity"
          value={severity}
          onChange={(v) => update({ severity: v })}
          options={SEVERITIES.map((s) => ({ value: s, label: severityLabel(s) }))}
          renderOption={(o) => (
            <span className="inline-flex items-center gap-2">
              <SeverityMark severity={o.value as Severity} />
              {o.label}
            </span>
          )}
        />
        <MultiSelect label="Category" value={category} onChange={(v) => update({ category: v })} options={RISK_CATEGORIES.map((c) => ({ value: c, label: categoryLabel(c) }))} />
        <MultiSelect label="Status" value={status} onChange={(v) => update({ status: v })} options={FINDING_STATUSES.map((s) => ({ value: s, label: statusLabel(s) }))} />
        <MultiSelect label="Confidence" value={confidence} onChange={(v) => update({ confidence: v })} options={CONFIDENCES.map((c) => ({ value: c, label: confidenceLabel(c) }))} />
        <Select
          label="Rule"
          placeholder="All rules"
          value={ruleId}
          onChange={(v) => update({ rule_id: v })}
          options={(rules.data ?? []).map((r) => ({ value: r.rule_id, label: `${r.rule_id} · ${r.name}` }))}
        />
        <Select label="Sort by" value={sort} onChange={(v) => update({ sort: v === "score" ? null : v })} options={SORTS.map((s) => ({ value: s, label: SORT_LABELS[s] }))} />
      </FilterBar>

      {identityId ? (
        <p className="mb-3 flex flex-wrap items-center gap-2 text-sm text-slate-700">
          Showing findings for one identity.
          <Link href={`/identities/${identityId}`} className="font-medium text-accent-700 hover:underline">
            View identity
          </Link>
          <button type="button" className="font-medium text-accent-700 hover:underline" onClick={() => update({ identity_id: null })}>
            Show all accounts
          </button>
        </p>
      ) : null}

      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <>
          <DataTable
            caption="Risk findings"
            columns={columns}
            rows={list.data?.items}
            rowKey={(f) => f.id}
            loading={list.loading}
            empty={<EmptyState title="No findings match these filters" description="Clear or change the filters to see more findings." className="border-0" />}
          />
          {list.data ? <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPageChange={(p) => update({ page: p })} label="findings" /> : null}
        </>
      )}
    </>
  );
}
