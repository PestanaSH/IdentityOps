"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Badge, EnabledBadge, PrivilegedBadge } from "@/components/ui/Badge";
import { Card, CardBody, CardHeader, DescriptionList } from "@/components/ui/Card";
import { PageHeader } from "@/components/ui/PageHeader";
import { ErrorState, LoadingSkeleton } from "@/components/ui/States";
import { endpoints } from "@/lib/endpoints";
import { humanize, shortenDn } from "@/lib/format";
import type { GroupDetail, GroupMemberOut } from "@/lib/types";
import { useApi } from "@/lib/useApi";

export default function GroupDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { data, error, loading, reload } = useApi(`group:${id}`, (signal) => endpoints.group(id, signal));
  const crumbs = [{ label: "Groups", href: "/groups" }, { label: data?.name ?? "Group" }];

  if (error) {
    return (
      <>
        <PageHeader title="Group" breadcrumbs={crumbs} />
        <ErrorState error={error} onRetry={reload} />
      </>
    );
  }
  if (!data || loading) {
    return (
      <>
        <PageHeader title="Group" breadcrumbs={crumbs} />
        <LoadingSkeleton rows={8} label="Loading group" />
      </>
    );
  }
  return <GroupView group={data} crumbs={crumbs} />;
}

function memberLink(m: GroupMemberOut) {
  const label = m.member_name ?? m.member_dn;
  if (m.member_type === "user" && m.identity_id) return { href: `/identities/${m.identity_id}`, label };
  if (m.member_type === "group" && m.group_id) return { href: `/groups/${m.group_id}`, label };
  return { href: null, label };
}

function GroupView({ group: g, crumbs }: { group: GroupDetail; crumbs: Array<{ label: string; href?: string }> }) {
  const members = [...(g.members ?? [])].sort((a, b) => a.member_type.localeCompare(b.member_type) || (a.member_name ?? a.member_dn).localeCompare(b.member_name ?? b.member_dn));
  const memberOf = g.member_of ?? [];
  return (
    <>
      <PageHeader
        title={g.name}
        breadcrumbs={crumbs}
        description={<span className="font-mono text-xs break-all">{g.distinguished_name}</span>}
        meta={
          <>
            {g.is_privileged ? <PrivilegedBadge tier={g.privilege_tier} /> : <Badge>Not privileged</Badge>}
            {g.group_scope ? <Badge>{humanize(g.group_scope)}</Badge> : null}
            <Badge tone="outline" className="border-0">
              {g.is_security === null ? "Type unknown" : g.is_security ? "Security group" : "Distribution group"}
            </Badge>
          </>
        }
      />
      {g.is_privileged && g.privilege_reason ? (
        <div className="mb-6 rounded-lg border border-accent-200 bg-accent-50 px-5 py-3 text-sm text-accent-800">
          <span className="font-semibold">Why this group is privileged: </span>
          {g.privilege_reason}
        </div>
      ) : null}
      <div className="grid gap-6 xl:grid-cols-3">
        <Card className="xl:col-span-2" aria-labelledby="members-heading">
          <CardHeader id="members-heading" title="Direct members" description={`${g.direct_member_count} direct member(s)`} />
          {members.length === 0 ? (
            <CardBody>
              <p className="text-sm text-slate-600">This group has no direct members.</p>
            </CardBody>
          ) : (
            <div className="overflow-x-auto">
              <table className="min-w-full text-sm">
                <caption className="sr-only">Direct members of {g.name}</caption>
                <thead className="bg-slate-50 text-left text-xs font-semibold tracking-wide text-slate-600 uppercase">
                  <tr>
                    <th scope="col" className="px-5 py-2">
                      Member
                    </th>
                    <th scope="col" className="px-5 py-2">
                      Type
                    </th>
                    <th scope="col" className="px-5 py-2">
                      Status
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {members.map((m) => {
                    const link = memberLink(m);
                    return (
                      <tr key={`${m.member_type}:${m.member_dn}`}>
                        <td className="px-5 py-2.5">
                          {link.href ? (
                            <Link href={link.href} className="font-medium break-words text-accent-700 hover:underline">
                              {link.label}
                            </Link>
                          ) : (
                            <span className="break-words">{link.label}</span>
                          )}
                          <p className="font-mono text-xs break-all text-slate-500">{m.member_dn}</p>
                        </td>
                        <td className="px-5 py-2.5">
                          <Badge>{humanize(m.member_type)}</Badge>
                        </td>
                        <td className="px-5 py-2.5">{m.member_type === "group" ? <span className="text-slate-400">—</span> : <EnabledBadge enabled={m.enabled} />}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>
        <div className="space-y-6">
          <Card aria-labelledby="details-heading">
            <CardHeader id="details-heading" title="Details" />
            <CardBody>
              <DescriptionList
                items={[
                  { label: "sAMAccountName", value: <span className="font-mono text-xs">{g.sam_account_name}</span> },
                  { label: "Description", value: g.description ?? <span className="text-slate-500">(empty)</span> },
                  { label: "OU", value: <span title={g.ou_dn ?? undefined}>{shortenDn(g.ou_dn)}</span> },
                  { label: "Object SID", value: <span className="font-mono text-xs break-all">{g.object_sid ?? "—"}</span> },
                ]}
              />
            </CardBody>
          </Card>
          <Card aria-labelledby="memberof-heading">
            <CardHeader id="memberof-heading" title="Member of" description="Groups this group belongs to" />
            {memberOf.length === 0 ? (
              <CardBody>
                <p className="text-sm text-slate-600">Not a member of any group.</p>
              </CardBody>
            ) : (
              <ul className="divide-y divide-slate-100">
                {memberOf.map((p) => (
                  <li key={`${p.id}-${p.via}`} className="flex flex-wrap items-center gap-2 px-5 py-2.5">
                    <Link href={`/groups/${p.id}`} className="min-w-0 flex-1 text-sm font-medium break-words text-accent-700 hover:underline">
                      {p.name}
                    </Link>
                    {p.is_privileged ? <PrivilegedBadge tier={p.privilege_tier} /> : null}
                    <Badge tone={p.via === "direct" ? "neutral" : "outline"}>{humanize(p.via)}</Badge>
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
