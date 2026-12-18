"use client";

import Link from "next/link";
import { BarList } from "@/components/charts/BarList";
import { TrendChart } from "@/components/charts/TrendChart";
import { FindingList } from "@/components/findings/FindingList";
import { RunDemoButton } from "@/components/findings/RunDemoButton";
import { SEVERITY_STYLES } from "@/components/ui/Badge";
import { Card, CardBody, CardHeader } from "@/components/ui/Card";
import { PageHeader } from "@/components/ui/PageHeader";
import { StatCard } from "@/components/ui/StatCard";
import { EmptyState, ErrorState, Skeleton } from "@/components/ui/States";
import { endpoints } from "@/lib/endpoints";
import { categoryLabel, formatDateTime, formatNumber, normalizeSeverityCounts, severityLabel, statusLabel } from "@/lib/format";
import { can } from "@/lib/permissions";
import { useSession } from "@/lib/session";
import type { DashboardSummary } from "@/lib/types";
import { useApi } from "@/lib/useApi";

export default function OverviewPage() {
  const { me } = useSession();
  const { data, error, loading, reload } = useApi("dashboard", (signal) => endpoints.dashboard(undefined, signal));

  return (
    <>
      <PageHeader
        title="Overview"
        description={
          data?.assessment ? (
            <>
              Latest assessment <span className="font-medium text-slate-800">{data.assessment.name}</span>, collected {formatDateTime(data.assessment.collected_at)} from{" "}
              <span className="font-medium text-slate-800">{data.assessment.environment_id}</span>.
            </>
          ) : (
            "Identity risk posture of your Active Directory."
          )
        }
      />
      {error ? <ErrorState error={error} onRetry={reload} /> : null}
      {!data && loading ? <OverviewSkeleton /> : null}
      {data && !data.assessment ? (
        <EmptyState
          title="No assessment yet"
          description={
            <>
              IdentityOps has no directory snapshot for your organisation. An assessment is created by importing a collection from the read-only collector, or by
              generating a synthetic demo dataset.
              {can.runDemoAssessment(me.role) ? null : " Ask an administrator to run one."}
            </>
          }
          action={<RunDemoButton onDone={reload} />}
        />
      ) : null}
      {data?.assessment ? <Dashboard data={data} /> : null}
    </>
  );
}

function OverviewSkeleton() {
  return (
    <div className="space-y-6" role="status" aria-label="Loading overview">
      <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-5">
        {Array.from({ length: 5 }, (_, i) => (
          <Skeleton key={i} className="h-24" />
        ))}
      </div>
      <div className="grid gap-6 lg:grid-cols-2">
        <Skeleton className="h-64" />
        <Skeleton className="h-64" />
      </div>
    </div>
  );
}

function Dashboard({ data }: { data: DashboardSummary }) {
  const severity = normalizeSeverityCounts(data.findings_by_severity);
  const totalBySeverity = severity.reduce((s, r) => s + r.count, 0);
  const categories = [...data.findings_by_category].sort((a, b) => b.count - a.count);

  return (
    <div className="space-y-6">
      {/* What is happening */}
      <section aria-labelledby="kpi-heading">
        <h2 id="kpi-heading" className="sr-only">
          Key figures
        </h2>
        <div className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-5">
          <StatCard label="Total identities" value={data.total_identities} href="/identities" hint={`${formatNumber(data.total_groups)} groups · ${formatNumber(data.total_computers)} computers`} />
          <StatCard label="Enabled" value={data.enabled_identities} href="/identities?status=enabled" />
          <StatCard
            label="Disabled"
            value={data.disabled_identities}
            href="/identities?status=disabled"
            hint={data.unknown_status_identities ? `${formatNumber(data.unknown_status_identities)} with unknown status` : undefined}
          />
          <StatCard label="Privileged" value={data.privileged_identities} href="/identities?privileged=true" hint="Direct or nested privileged group members" />
          <StatCard label="Open findings" value={data.open_findings} href="/findings?status=open&status=under_investigation" hint="Open or under investigation" emphasis />
        </div>
      </section>

      {/* What is risky */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card aria-labelledby="sev-heading">
          <CardHeader id="sev-heading" title="Open findings by severity" description={`${formatNumber(totalBySeverity)} open or under investigation`} />
          <CardBody>
            {totalBySeverity === 0 ? (
              <p className="text-sm text-slate-600">No open findings in this assessment.</p>
            ) : (
              <BarList
                label="Findings by severity"
                data={severity.map((s) => ({
                  key: s.key,
                  label: severityLabel(s.key),
                  count: s.count,
                  barClass: SEVERITY_STYLES[s.key].mark,
                  href: `/findings?severity=${s.key}&status=open&status=under_investigation`,
                }))}
              />
            )}
          </CardBody>
        </Card>
        <Card aria-labelledby="cat-heading">
          <CardHeader id="cat-heading" title="Open findings by category" description="Where the identity risk concentrates" />
          <CardBody>
            {categories.length === 0 ? (
              <p className="text-sm text-slate-600">No open findings in this assessment.</p>
            ) : (
              <BarList
                label="Findings by category"
                data={categories.map((c) => ({ key: c.key, label: categoryLabel(c.key), count: c.count, href: `/findings?category=${c.key}&status=open&status=under_investigation` }))}
              />
            )}
            {data.findings_by_status.length > 0 ? (
              <p className="mt-4 border-t border-slate-100 pt-3 text-xs text-slate-600">
                All findings by status:{" "}
                {data.findings_by_status.map((s, i) => (
                  <span key={s.key} className="tabular">
                    {i > 0 ? " · " : ""}
                    {statusLabel(s.key)} {formatNumber(s.count)}
                  </span>
                ))}
              </p>
            ) : null}
          </CardBody>
        </Card>
      </div>

      {/* What to look at first / what is new */}
      <div className="grid gap-6 lg:grid-cols-2">
        <Card aria-labelledby="top-heading">
          <CardHeader
            id="top-heading"
            title="Top priorities"
            description="Highest-scoring findings to investigate first"
            actions={
              <Link href="/findings?sort=score" className="text-sm font-medium text-accent-700 hover:underline">
                All findings
              </Link>
            }
          />
          {data.top_findings.length === 0 ? (
            <CardBody>
              <p className="text-sm text-slate-600">Nothing needs review right now.</p>
            </CardBody>
          ) : (
            <FindingList findings={data.top_findings} label="Top priority findings" />
          )}
        </Card>
        <Card aria-labelledby="recent-heading">
          <CardHeader
            id="recent-heading"
            title="Recently detected"
            description="New findings in the latest assessment"
            actions={
              <Link href="/findings?sort=detected" className="text-sm font-medium text-accent-700 hover:underline">
                By detection date
              </Link>
            }
          />
          {data.recent_findings.length === 0 ? (
            <CardBody>
              <p className="text-sm text-slate-600">No new findings compared with the previous assessment.</p>
            </CardBody>
          ) : (
            <FindingList findings={data.recent_findings} label="Recently detected findings" showDate />
          )}
        </Card>
      </div>

      {/* Trend */}
      {data.trend.length >= 2 ? (
        <Card aria-labelledby="trend-heading">
          <CardHeader id="trend-heading" title="Trend across assessments" />
          <CardBody>
            <TrendChart points={data.trend} />
          </CardBody>
        </Card>
      ) : null}
    </div>
  );
}

