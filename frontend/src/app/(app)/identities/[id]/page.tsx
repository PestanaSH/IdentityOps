"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import type { ReactNode } from "react";
import { AttributeStateBadge, Badge, EnabledBadge, PrivilegedBadge, SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Card, CardBody, CardHeader, DescriptionList } from "@/components/ui/Card";
import { PageHeader } from "@/components/ui/PageHeader";
import { EmptyState, ErrorState, LoadingSkeleton } from "@/components/ui/States";
import { endpoints } from "@/lib/endpoints";
import { accountLabel, formatDate, formatDateTime, formatPath, formatRelativeDays, formatScore, humanize, shortenDn } from "@/lib/format";
import type { IdentityDetail } from "@/lib/types";
import { useApi } from "@/lib/useApi";

export default function IdentityDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { data, error, loading, reload } = useApi(`identity:${id}`, (signal) => endpoints.identity(id, signal));
  const crumbs = [{ label: "Identities", href: "/identities" }, { label: data ? accountLabel(data.display_name, data.sam_account_name) : "Identity" }];

  if (error) {
    return (
      <>
        <PageHeader title="Identity" breadcrumbs={crumbs} />
        <ErrorState error={error} onRetry={reload} />
      </>
    );
  }
  if (!data || loading) {
    return (
      <>
        <PageHeader title="Identity" breadcrumbs={crumbs} />
        <LoadingSkeleton rows={8} label="Loading identity" />
      </>
    );
  }
  return <IdentityView identity={data} crumbs={crumbs} />;
}

const ATTRIBUTE_ROWS: Array<{ key: string; label: string; value: (i: IdentityDetail) => ReactNode; raw: (i: IdentityDetail) => unknown }> = [
  { key: "display_name", label: "Display name", raw: (i) => i.display_name, value: (i) => i.display_name },
  { key: "user_principal_name", label: "User principal name", raw: (i) => i.user_principal_name, value: (i) => <span className="break-all">{i.user_principal_name}</span> },
  { key: "department", label: "Department", raw: (i) => i.department, value: (i) => i.department },
  { key: "title", label: "Job title", raw: (i) => i.title, value: (i) => i.title },
  {
    key: "manager",
    label: "Manager",
    raw: (i) => i.manager_dn,
    value: (i) =>
      i.manager_id ? (
        <Link href={`/identities/${i.manager_id}`} className="text-accent-700 hover:underline">
          {i.manager_name ?? i.manager_dn}
        </Link>
      ) : (
        <span className="break-all">{i.manager_name ?? i.manager_dn}</span>
      ),
  },
  { key: "owner", label: "Owner", raw: (i) => i.owner, value: (i) => i.owner },
  { key: "description", label: "Description", raw: (i) => i.description, value: (i) => <span className="whitespace-pre-wrap">{i.description}</span> },
  { key: "enabled", label: "Account enabled", raw: (i) => i.enabled, value: (i) => (i.enabled === null ? null : i.enabled ? "Yes" : "No") },
  { key: "admin_count", label: "adminCount flag", raw: (i) => i.admin_count, value: (i) => (i.admin_count === null ? null : i.admin_count ? "Set" : "Not set") },
  { key: "when_created", label: "Created", raw: (i) => i.when_created, value: (i) => <DateValue value={i.when_created} /> },
  { key: "last_logon", label: "Last logon", raw: (i) => i.last_logon_at, value: (i) => <DateValue value={i.last_logon_at} relative /> },
  { key: "password_last_set", label: "Password last set", raw: (i) => i.password_last_set_at, value: (i) => <DateValue value={i.password_last_set_at} relative /> },
  { key: "account_expires", label: "Account expires", raw: (i) => i.account_expires_at, value: (i) => <DateValue value={i.account_expires_at} relative /> },
  { key: "object_sid", label: "Object SID", raw: (i) => i.object_sid, value: (i) => <span className="font-mono text-xs break-all">{i.object_sid}</span> },
];

function DateValue({ value, relative }: { value: string | null; relative?: boolean }) {
  if (!value) return null;
  return (
    <span className="tabular">
      {formatDateTime(value)}
      {relative ? <span className="ml-1 text-slate-500">({formatRelativeDays(value)})</span> : null}
    </span>
  );
}

function AttributeValue({ state, raw, children }: { state: string | undefined; raw: unknown; children: ReactNode }) {
  if (state === "not_collected") return <span className="text-slate-500 italic">Unknown — the collector did not provide this attribute</span>;
  if (state === "never") return <span className="text-slate-700">Never</span>;
  if (state === "empty" || raw === null || raw === undefined || raw === "") return <span className="text-slate-500">(empty)</span>;
  return <>{children}</>;
}

function IdentityView({ identity: i, crumbs }: { identity: IdentityDetail; crumbs: Array<{ label: string; href?: string }> }) {
  const known = new Set(ATTRIBUTE_ROWS.map((r) => r.key));
  const extraKeys = Object.keys(i.attribute_status).filter((k) => !known.has(k));
  const groups = [...(i.groups ?? [])].sort((a, b) => Number(b.is_privileged) - Number(a.is_privileged) || a.name.localeCompare(b.name));
  const notCollected = Object.values(i.attribute_status).filter((s) => s === "not_collected").length;

  return (
    <>
      <PageHeader
        title={accountLabel(i.display_name, i.sam_account_name)}
        breadcrumbs={crumbs}
        description={<span className="font-mono text-xs break-all">{i.distinguished_name}</span>}
        meta={
          <>
            <EnabledBadge enabled={i.enabled} />
            {i.is_privileged ? <PrivilegedBadge /> : <Badge>Not privileged</Badge>}
            <Badge tone="outline" className="border-0 font-mono">
              {i.sam_account_name}
            </Badge>
            {i.findings && i.findings.length > 0 ? <Badge tone="warning">{i.findings.length} finding(s) to review</Badge> : null}
          </>
        }
      />

      <div className="grid gap-6 xl:grid-cols-3">
        <div className="space-y-6 xl:col-span-2">
          <Card aria-labelledby="attr-heading">
            <CardHeader
              id="attr-heading"
              title="Attributes and provenance"
              description={
                notCollected > 0
                  ? `${notCollected} attribute(s) were not collected in this assessment. Unknown is not the same as empty: rules that need them did not run.`
                  : "Every attribute shows whether it was present, empty, never set, or not collected."
              }
            />
            <div className="overflow-x-auto">
              <table className="min-w-full text-sm">
                <caption className="sr-only">Identity attributes with provenance</caption>
                <thead className="bg-slate-50 text-left text-xs font-semibold tracking-wide text-slate-600 uppercase">
                  <tr>
                    <th scope="col" className="px-5 py-2">
                      Attribute
                    </th>
                    <th scope="col" className="px-5 py-2">
                      Value
                    </th>
                    <th scope="col" className="px-5 py-2">
                      Provenance
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {ATTRIBUTE_ROWS.map((row) => {
                    const state = i.attribute_status[row.key];
                    return (
                      <tr key={row.key} className={state === "not_collected" ? "bg-slate-50/60" : undefined}>
                        <th scope="row" className="px-5 py-2.5 text-left font-normal whitespace-nowrap text-slate-600">
                          {row.label}
                        </th>
                        <td className="px-5 py-2.5 break-words text-slate-900">
                          <AttributeValue state={state} raw={row.raw(i)}>
                            {row.value(i)}
                          </AttributeValue>
                        </td>
                        <td className="px-5 py-2.5">{state ? <AttributeStateBadge state={state} /> : <span className="text-xs text-slate-400">—</span>}</td>
                      </tr>
                    );
                  })}
                  {extraKeys.map((k) => (
                    <tr key={k}>
                      <th scope="row" className="px-5 py-2.5 text-left font-normal text-slate-600">
                        {humanize(k)}
                      </th>
                      <td className="px-5 py-2.5 text-slate-500">—</td>
                      <td className="px-5 py-2.5">
                        <AttributeStateBadge state={i.attribute_status[k]} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>

          <Card aria-labelledby="findings-heading">
            <CardHeader
              id="findings-heading"
              title="Associated findings"
              actions={
                i.findings && i.findings.length > 0 ? (
                  <Link href={`/findings?identity_id=${i.id}`} className="text-sm font-medium text-accent-700 hover:underline">
                    Open in findings
                  </Link>
                ) : null
              }
            />
            {i.findings && i.findings.length > 0 ? (
              <ul className="divide-y divide-slate-100">
                {i.findings.map((f) => (
                  <li key={f.id} className="flex flex-wrap items-center gap-3 px-5 py-3">
                    <SeverityBadge severity={f.severity} />
                    <Link href={`/findings/${f.id}`} className="min-w-0 flex-1 text-sm font-medium break-words text-accent-700 hover:underline">
                      {f.title}
                    </Link>
                    <span className="font-mono text-xs text-slate-500">{f.rule_id}</span>
                    <StatusBadge status={f.status} />
                    <span className="tabular w-12 text-right text-sm font-semibold">{formatScore(f.score)}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <CardBody>
                <p className="text-sm text-slate-600">No findings for this account in this assessment.</p>
              </CardBody>
            )}
          </Card>
        </div>

        <div className="space-y-6">
          <Card aria-labelledby="summary-heading">
            <CardHeader id="summary-heading" title="Summary" />
            <CardBody>
              <DescriptionList
                items={[
                  { label: "OU", value: <span title={i.ou_dn ?? undefined}>{shortenDn(i.ou_dn)}</span> },
                  {
                    label: "Manager",
                    value: i.manager_id ? (
                      <Link href={`/identities/${i.manager_id}`} className="text-accent-700 hover:underline">
                        {i.manager_name ?? "View manager"}
                      </Link>
                    ) : (
                      (i.manager_name ?? (i.attribute_status.manager === "not_collected" ? <span className="text-slate-500 italic">Not collected</span> : <span className="text-slate-500">None recorded</span>))
                    ),
                  },
                  { label: "Direct groups", value: <span className="tabular">{i.direct_group_count}</span> },
                  { label: "Effective groups", value: <span className="tabular">{i.effective_group_count}</span> },
                  { label: "Last logon", value: <span className="tabular">{formatDate(i.last_logon_at)}</span> },
                  { label: "Object GUID", value: <span className="font-mono text-xs break-all">{i.object_guid}</span> },
                ]}
              />
            </CardBody>
          </Card>

          {i.privileged_groups.length > 0 ? (
            <Card aria-labelledby="priv-heading">
              <CardHeader id="priv-heading" title="Privileged access paths" description="How this account obtains privileged group membership" />
              <ul className="divide-y divide-slate-100">
                {i.privileged_groups.map((pg, idx) => (
                  <li key={`${pg.group_guid ?? pg.name ?? idx}`} className="px-5 py-3">
                    <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-slate-900">
                      {pg.name ?? "Privileged group"}
                      {pg.tier ? <Badge tone="accent">{pg.tier}</Badge> : null}
                      {pg.via ? <Badge tone={pg.via === "nested" ? "warning" : "neutral"}>{humanize(pg.via)}</Badge> : null}
                    </p>
                    {Array.isArray(pg.path) && pg.path.length > 0 ? (
                      <p className="mt-1 text-sm break-words text-slate-600">
                        <span className="sr-only">Path: </span>
                        {i.sam_account_name} › {formatPath(pg.path)}
                      </p>
                    ) : null}
                    {pg.matched_by ? <p className="mt-0.5 text-xs text-slate-500">Matched by {pg.matched_by.toUpperCase()}</p> : null}
                  </li>
                ))}
              </ul>
            </Card>
          ) : null}

          <Card aria-labelledby="groups-heading">
            <CardHeader id="groups-heading" title="Group memberships" description={`${i.direct_group_count} direct · ${i.effective_group_count} effective`} />
            {groups.length === 0 ? (
              <CardBody>
                <EmptyState title="No group memberships" className="border-0 py-4" />
              </CardBody>
            ) : (
              <ul className="divide-y divide-slate-100">
                {groups.map((g) => (
                  <li key={`${g.id}-${g.via}`} className={g.is_privileged ? "flex flex-wrap items-center gap-2 bg-accent-50/50 px-5 py-2.5" : "flex flex-wrap items-center gap-2 px-5 py-2.5"}>
                    <Link href={`/groups/${g.id}`} className="min-w-0 flex-1 text-sm font-medium break-words text-accent-700 hover:underline">
                      {g.name}
                    </Link>
                    {g.is_privileged ? <PrivilegedBadge tier={g.privilege_tier} /> : null}
                    <Badge tone={g.via === "direct" ? "neutral" : "outline"}>{humanize(g.via)}</Badge>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>
      </div>
    </>
  );
}
