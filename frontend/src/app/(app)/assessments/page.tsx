"use client";

import { Suspense } from "react";
import { RunDemoButton } from "@/components/findings/RunDemoButton";
import { Badge, type Tone } from "@/components/ui/Badge";
import { Card, CardBody, CardHeader } from "@/components/ui/Card";
import { DataTable, Pagination, type Column } from "@/components/ui/DataTable";
import { PageHeader } from "@/components/ui/PageHeader";
import { EmptyState, ErrorState } from "@/components/ui/States";
import { endpoints } from "@/lib/endpoints";
import { formatDateTime, formatNumber, humanize } from "@/lib/format";
import { can } from "@/lib/permissions";
import { getPage } from "@/lib/query";
import { useSession } from "@/lib/session";
import type { AssessmentOut } from "@/lib/types";
import { useApi } from "@/lib/useApi";
import { useQueryState } from "@/lib/useQueryState";

const PAGE_SIZE = 25;
const STATUS_TONE: Record<string, Tone> = { completed: "success", processing: "info", failed: "danger" };

export default function AssessmentsPage() {
  return (
    <Suspense fallback={null}>
      <AssessmentsView />
    </Suspense>
  );
}

function AssessmentsView() {
  const { me } = useSession();
  const { params, update, key } = useQueryState();
  const page = getPage(params);
  const list = useApi(`assessments?${key}`, (signal) => endpoints.assessments({ page, page_size: PAGE_SIZE }, signal));

  const columns: Column<AssessmentOut>[] = [
    {
      key: "name",
      header: "Assessment",
      render: (a) => (
        <div>
          <p className="font-medium break-words text-slate-900">{a.name}</p>
          <p className="text-xs break-words text-slate-500">{a.environment_id}</p>
        </div>
      ),
    },
    {
      key: "source",
      header: "Source",
      render: (a) => (
        <div className="flex flex-wrap gap-1">
          <Badge>{a.source === "demo" ? "Demo" : "Import"}</Badge>
          {a.is_synthetic ? <Badge tone="warning">Synthetic</Badge> : null}
        </div>
      ),
    },
    { key: "collected", header: "Collected", hideBelow: "md", render: (a) => <span className="tabular">{formatDateTime(a.collected_at)}</span> },
    { key: "ruleset", header: "Ruleset", hideBelow: "lg", render: (a) => <span className="font-mono text-xs">{a.ruleset_version ?? "—"}</span> },
    {
      key: "stats",
      header: "Users / groups / computers",
      hideBelow: "sm",
      render: (a) => (
        <span className="tabular">
          {formatNumber(a.stats.users)} / {formatNumber(a.stats.groups)} / {formatNumber(a.stats.computers)}
        </span>
      ),
    },
    { key: "findings", header: "Findings", align: "right", render: (a) => formatNumber(a.stats.findings) },
    {
      key: "status",
      header: "Status",
      render: (a) => (
        <div>
          <Badge tone={STATUS_TONE[a.status] ?? "neutral"}>{humanize(a.status)}</Badge>
          {a.error_message ? <p className="mt-1 text-xs break-words text-rose-700">{a.error_message}</p> : null}
        </div>
      ),
    },
  ];

  return (
    <>
      <PageHeader
        title="Assessments"
        description="Each assessment is an immutable, point-in-time snapshot of the directory and the findings computed from it."
        actions={can.runDemoAssessment(me.role) ? <RunDemoButton onDone={list.reload} /> : null}
      />
      <div className="grid gap-6 xl:grid-cols-3">
        <div className="xl:col-span-2">
          {list.error ? (
            <ErrorState error={list.error} onRetry={list.reload} />
          ) : (
            <>
              <DataTable
                caption="Assessments"
                columns={columns}
                rows={list.data?.items}
                rowKey={(a) => a.id}
                loading={list.loading}
                empty={
                  <EmptyState
                    title="No assessments yet"
                    description={can.runDemoAssessment(me.role) ? "Run a demo assessment to explore IdentityOps with synthetic data." : "Ask an administrator to run or import an assessment."}
                    className="border-0"
                  />
                }
              />
              {list.data ? <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPageChange={(p) => update({ page: p })} label="assessments" /> : null}
            </>
          )}
        </div>
        <Card aria-labelledby="collect-heading" className="h-fit">
          <CardHeader id="collect-heading" title="Collecting real data" />
          <CardBody className="space-y-3 text-sm text-slate-700">
            <p>
              Real assessments come from the <span className="font-medium">read-only collector</span>. It reads an allow-list of user, group and computer attributes over
              LDAPS with a least-privilege account, and never collects passwords, hashes or other secrets.
            </p>
            <p>
              The collector produces a JSON document in the collection contract (version 1.0). An administrator imports it with{" "}
              <code className="rounded bg-slate-100 px-1 py-0.5 font-mono text-xs">POST /api/v1/assessments/import</code>. The import runs through the same validation and
              detection pipeline as the demo data.
            </p>
            <p className="text-slate-500">There is no upload screen in this version. Demo assessments use synthetic data and are labelled as such everywhere.</p>
          </CardBody>
        </Card>
      </div>
    </>
  );
}
