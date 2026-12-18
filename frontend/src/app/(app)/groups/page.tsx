"use client";

import Link from "next/link";
import { Suspense } from "react";
import { Badge, PrivilegedBadge } from "@/components/ui/Badge";
import { DataTable, Pagination, type Column } from "@/components/ui/DataTable";
import { FilterBar, SearchInput, Select } from "@/components/ui/Form";
import { PageHeader } from "@/components/ui/PageHeader";
import { EmptyState, ErrorState } from "@/components/ui/States";
import { endpoints } from "@/lib/endpoints";
import { formatNumber, humanize, shortenDn } from "@/lib/format";
import { getBool, getEnum, getPage, getString } from "@/lib/query";
import type { GroupListItem } from "@/lib/types";
import { useApi } from "@/lib/useApi";
import { useQueryState } from "@/lib/useQueryState";

const PAGE_SIZE = 25;
const SORTS = ["name", "members"] as const;

export default function GroupsPage() {
  return (
    <>
      <PageHeader title="Groups" description="Security and distribution groups in the latest assessment, with privileged groups highlighted." />
      <Suspense fallback={null}>
        <GroupsView />
      </Suspense>
    </>
  );
}

function GroupsView() {
  const { params, update, reset, key } = useQueryState();
  const q = getString(params, "q");
  const privileged = getBool(params, "privileged");
  const sort = getEnum(params, "sort", SORTS) ?? "name";
  const page = getPage(params);
  const list = useApi(`groups?${key}`, (signal) => endpoints.groups({ q, privileged, sort, page, page_size: PAGE_SIZE }, signal));
  const active = [q, privileged].filter((v) => v !== undefined && v !== "").length;

  const columns: Column<GroupListItem>[] = [
    {
      key: "name",
      header: "Group",
      render: (g) => (
        <div>
          <Link href={`/groups/${g.id}`} className="font-medium break-words text-accent-700 hover:underline">
            {g.name}
          </Link>
          {g.description ? <p className="text-xs break-words text-slate-500">{g.description}</p> : null}
        </div>
      ),
    },
    {
      key: "priv",
      header: "Privilege",
      render: (g) =>
        g.is_privileged ? (
          <div className="space-y-1">
            <PrivilegedBadge tier={g.privilege_tier} />
            {g.privilege_reason ? <p className="text-xs text-slate-500">{g.privilege_reason}</p> : null}
          </div>
        ) : (
          <span className="text-slate-400">—</span>
        ),
    },
    { key: "scope", header: "Scope", hideBelow: "md", render: (g) => (g.group_scope ? <Badge>{humanize(g.group_scope)}</Badge> : <span className="text-slate-400">—</span>) },
    { key: "type", header: "Type", hideBelow: "lg", render: (g) => (g.is_security === null ? "Unknown" : g.is_security ? "Security" : "Distribution") },
    { key: "ou", header: "OU", hideBelow: "xl", render: (g) => <span title={g.ou_dn ?? undefined}>{shortenDn(g.ou_dn)}</span> },
    { key: "members", header: "Direct members", align: "right", render: (g) => formatNumber(g.direct_member_count) },
  ];

  return (
    <>
      <FilterBar onReset={reset} activeCount={active}>
        <SearchInput className="sm:col-span-2" label="Search" placeholder="Group name…" value={q} onChange={(v) => update({ q: v })} />
        <Select
          label="Privileged"
          placeholder="Any"
          value={privileged === undefined ? "" : String(privileged)}
          onChange={(v) => update({ privileged: v })}
          options={[
            { value: "true", label: "Privileged only" },
            { value: "false", label: "Not privileged" },
          ]}
        />
        <Select
          label="Sort by"
          value={sort}
          onChange={(v) => update({ sort: v === "name" ? null : v })}
          options={[
            { value: "name", label: "Name" },
            { value: "members", label: "Member count" },
          ]}
        />
      </FilterBar>
      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <>
          <DataTable
            caption="Groups"
            columns={columns}
            rows={list.data?.items}
            rowKey={(g) => g.id}
            loading={list.loading}
            empty={<EmptyState title="No groups match these filters" className="border-0" />}
          />
          {list.data ? <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPageChange={(p) => update({ page: p })} label="groups" /> : null}
        </>
      )}
    </>
  );
}
