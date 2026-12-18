"use client";

import Link from "next/link";
import { Suspense } from "react";
import { EnabledBadge, PrivilegedBadge, SeverityBadge } from "@/components/ui/Badge";
import { DataTable, Pagination, type Column } from "@/components/ui/DataTable";
import { FilterBar, SearchInput, Select } from "@/components/ui/Form";
import { PageHeader } from "@/components/ui/PageHeader";
import { EmptyState, ErrorState } from "@/components/ui/States";
import { endpoints } from "@/lib/endpoints";
import { accountLabel, formatDate, formatNumber, formatRelativeDays, shortenDn } from "@/lib/format";
import { getBool, getEnum, getPage, getString } from "@/lib/query";
import type { IdentityListItem } from "@/lib/types";
import { useApi } from "@/lib/useApi";
import { useQueryState } from "@/lib/useQueryState";

const PAGE_SIZE = 25;
const STATUSES = ["enabled", "disabled", "unknown"] as const;
const SORTS = ["name", "last_logon", "groups", "risk"] as const;
const SORT_LABELS: Record<(typeof SORTS)[number], string> = { name: "Name", last_logon: "Last logon", groups: "Group count", risk: "Risk" };

export default function IdentitiesPage() {
  return (
    <>
      <PageHeader title="Identities" description="User accounts in the latest assessment. Filter to find accounts that need review." />
      <Suspense fallback={null}>
        <IdentitiesView />
      </Suspense>
    </>
  );
}

function IdentitiesView() {
  const { params, update, reset, key } = useQueryState();
  const q = getString(params, "q");
  const status = getEnum(params, "status", STATUSES);
  const department = getString(params, "department");
  const ou = getString(params, "ou");
  const privileged = getBool(params, "privileged");
  const hasFindings = getBool(params, "has_findings");
  const sort = getEnum(params, "sort", SORTS) ?? "name";
  const page = getPage(params);

  const facets = useApi("facets", (signal) => endpoints.identityFacets(signal));
  const list = useApi(`identities?${key}`, (signal) =>
    endpoints.identities({ q, status, department, ou, privileged, has_findings: hasFindings, sort, page, page_size: PAGE_SIZE }, signal),
  );

  const active = [q, status, department, ou, privileged, hasFindings].filter((v) => v !== undefined && v !== "").length;
  const boolValue = (v: boolean | undefined) => (v === undefined ? "" : String(v));

  const columns: Column<IdentityListItem>[] = [
    {
      key: "account",
      header: "Account",
      render: (r) => (
        <div className="min-w-0">
          <Link href={`/identities/${r.id}`} className="font-medium break-words text-accent-700 hover:underline">
            {accountLabel(r.display_name, r.sam_account_name)}
          </Link>
          <p className="font-mono text-xs break-all text-slate-500">{r.sam_account_name}</p>
        </div>
      ),
    },
    { key: "department", header: "Department", hideBelow: "md", render: (r) => r.department ?? <span className="text-slate-400">—</span> },
    {
      key: "ou",
      header: "OU",
      hideBelow: "xl",
      render: (r) => (
        <span title={r.ou_dn ?? undefined} className="text-slate-700">
          {shortenDn(r.ou_dn)}
        </span>
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (r) => (
        <div className="flex flex-wrap gap-1">
          <EnabledBadge enabled={r.enabled} />
          {r.is_privileged ? <PrivilegedBadge /> : null}
        </div>
      ),
    },
    {
      key: "last_logon",
      header: "Last logon",
      hideBelow: "lg",
      render: (r) =>
        r.last_logon_at ? (
          <span className="tabular" title={formatRelativeDays(r.last_logon_at)}>
            {formatDate(r.last_logon_at)}
          </span>
        ) : (
          <span className="text-slate-400">—</span>
        ),
    },
    { key: "groups", header: "Groups", align: "right", hideBelow: "sm", render: (r) => formatNumber(r.direct_group_count) },
    {
      key: "findings",
      header: "Open findings",
      render: (r) =>
        r.open_findings ? (
          <span className="flex flex-wrap items-center gap-2">
            <span className="tabular font-medium">{formatNumber(r.open_findings)}</span>
            {r.max_severity ? <SeverityBadge severity={r.max_severity} /> : null}
          </span>
        ) : (
          <span className="text-slate-400">None</span>
        ),
    },
  ];

  return (
    <>
      <FilterBar onReset={reset} activeCount={active}>
        <SearchInput className="sm:col-span-2" label="Search" placeholder="Name, account, UPN…" value={q} onChange={(v) => update({ q: v })} />
        <Select label="Status" placeholder="All" value={status ?? ""} onChange={(v) => update({ status: v })} options={STATUSES.map((s) => ({ value: s, label: s[0].toUpperCase() + s.slice(1) }))} />
        <Select
          label="Department"
          placeholder="All"
          value={department}
          onChange={(v) => update({ department: v })}
          options={(facets.data?.departments ?? []).map((d) => ({ value: d.key, label: `${d.key} (${d.count})` }))}
        />
        <Select
          label="Organisational unit"
          placeholder="All"
          value={ou}
          onChange={(v) => update({ ou: v })}
          options={(facets.data?.organizational_units ?? []).map((o) => ({ value: o.key, label: `${shortenDn(o.key)} (${o.count})` }))}
        />
        <Select
          label="Privileged"
          placeholder="Any"
          value={boolValue(privileged)}
          onChange={(v) => update({ privileged: v })}
          options={[
            { value: "true", label: "Privileged only" },
            { value: "false", label: "Not privileged" },
          ]}
        />
        <Select
          label="Open findings"
          placeholder="Any"
          value={boolValue(hasFindings)}
          onChange={(v) => update({ has_findings: v })}
          options={[
            { value: "true", label: "With open findings" },
            { value: "false", label: "Without open findings" },
          ]}
        />
        <Select label="Sort by" value={sort} onChange={(v) => update({ sort: v === "name" ? null : v })} options={SORTS.map((s) => ({ value: s, label: SORT_LABELS[s] }))} />
      </FilterBar>

      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <>
          <DataTable
            caption="Identities"
            columns={columns}
            rows={list.data?.items}
            rowKey={(r) => r.id}
            loading={list.loading}
            empty={<EmptyState title="No identities match these filters" description="Clear or change the filters to see more accounts." className="border-0" />}
          />
          {list.data ? <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPageChange={(p) => update({ page: p })} label="identities" /> : null}
        </>
      )}
    </>
  );
}
