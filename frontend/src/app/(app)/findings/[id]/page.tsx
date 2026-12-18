"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { Evidence } from "@/components/findings/Evidence";
import { ScorePanel } from "@/components/findings/ScorePanel";
import { History, Notes, StatusForm } from "@/components/findings/Workflow";
import { Badge, ConfidenceBadge, SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Card, CardBody, CardHeader, DescriptionList } from "@/components/ui/Card";
import { PageHeader } from "@/components/ui/PageHeader";
import { ErrorState, LoadingSkeleton } from "@/components/ui/States";
import { endpoints } from "@/lib/endpoints";
import { categoryLabel, formatDateTime, formatScore, humanize } from "@/lib/format";
import { can } from "@/lib/permissions";
import { useSession } from "@/lib/session";
import type { FindingDetail } from "@/lib/types";
import { useApi } from "@/lib/useApi";

export default function FindingDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { data, error, reload, setData } = useApi(`finding:${id}`, (signal) => endpoints.finding(id, signal));
  const crumbs = [{ label: "Risk Findings", href: "/findings" }, { label: data?.rule_id ?? "Finding" }];

  if (error && !data) {
    return (
      <>
        <PageHeader title="Finding" breadcrumbs={crumbs} />
        <ErrorState error={error} onRetry={reload} />
      </>
    );
  }
  if (!data) {
    return (
      <>
        <PageHeader title="Finding" breadcrumbs={crumbs} />
        <LoadingSkeleton rows={10} label="Loading finding" />
      </>
    );
  }
  return <FindingView finding={data} crumbs={crumbs} onUpdated={setData} />;
}

function FindingView({ finding: f, crumbs, onUpdated }: { finding: FindingDetail; crumbs: Array<{ label: string; href?: string }>; onUpdated: (f: FindingDetail) => void }) {
  const { me } = useSession();
  const canTriage = can.triageFindings(me.role);
  return (
    <>
      <PageHeader
        title={f.title}
        breadcrumbs={crumbs}
        meta={
          <>
            <SeverityBadge severity={f.severity} />
            <StatusBadge status={f.status} />
            <Badge tone="outline" className="border-0">
              Confidence: {humanize(f.confidence)}
            </Badge>
            <Badge tone="accent">
              Score <span className="tabular">{formatScore(f.score)}</span>
            </Badge>
          </>
        }
      />

      <div role="note" className="mb-6 flex items-start gap-2 rounded-lg border border-sky-200 bg-sky-50 px-4 py-3 text-sm text-sky-900">
        <svg aria-hidden="true" viewBox="0 0 16 16" className="mt-0.5 h-4 w-4 shrink-0" fill="none" stroke="currentColor" strokeWidth="1.5">
          <circle cx="8" cy="8" r="6.5" />
          <path d="M8 7v4M8 5v.01" strokeLinecap="round" />
        </svg>
        <p>
          <span className="font-semibold">IdentityOps never changes Active Directory.</span> Statuses and notes record your investigation here only. Any change to the
          directory must go through your own change process.
        </p>
      </div>

      <div className="grid gap-6 xl:grid-cols-3">
        <div className="space-y-6 xl:col-span-2">
          <Card aria-labelledby="desc-heading">
            <CardHeader id="desc-heading" title="What was detected" />
            <CardBody className="space-y-4">
              <p className="text-sm break-words whitespace-pre-wrap text-slate-800">{f.description}</p>
              <DescriptionList
                items={[
                  {
                    label: "Account",
                    value: f.identity_id ? (
                      <Link href={`/identities/${f.identity_id}`} className="font-medium text-accent-700 hover:underline">
                        {f.object_label}
                      </Link>
                    ) : (
                      f.object_label
                    ),
                  },
                  { label: "Object type", value: humanize(f.object_type) },
                  {
                    label: "Rule",
                    value: (
                      <span>
                        <span className="font-mono">{f.rule_id}</span> v{f.rule_version}
                        {f.rule_name ? <span className="text-slate-600"> · {f.rule_name}</span> : null}
                      </span>
                    ),
                  },
                  { label: "Category", value: categoryLabel(f.category) },
                  { label: "Confidence", value: <ConfidenceBadge confidence={f.confidence} /> },
                  { label: "Detected", value: <span className="tabular">{formatDateTime(f.detected_at)}</span> },
                  { label: "Last updated", value: <span className="tabular">{formatDateTime(f.updated_at)}</span> },
                ]}
              />
            </CardBody>
          </Card>

          <Card aria-labelledby="evidence-heading">
            <CardHeader id="evidence-heading" title="Evidence" description="Raw values from the collected snapshot that triggered this finding" />
            <CardBody>
              <Evidence evidence={f.evidence ?? {}} />
            </CardBody>
          </Card>

          <Card aria-labelledby="rec-heading">
            <CardHeader id="rec-heading" title="Recommended investigation" />
            <CardBody>
              <p className="text-sm break-words whitespace-pre-wrap text-slate-800">{f.recommendation}</p>
            </CardBody>
          </Card>

          <Card aria-labelledby="notes-heading">
            <CardHeader id="notes-heading" title="Investigation notes" />
            <CardBody>
              <Notes finding={f} canAdd={can.addNotes(me.role)} onUpdated={onUpdated} />
            </CardBody>
          </Card>
        </div>

        <div className="space-y-6">
          <Card aria-labelledby="why-heading">
            <CardHeader id="why-heading" title="Why this severity" />
            <CardBody>
              <ScorePanel finding={f} />
            </CardBody>
          </Card>

          <Card aria-labelledby="status-heading">
            <CardHeader id="status-heading" title="Investigation status" />
            <CardBody>
              {canTriage ? (
                <StatusForm finding={f} onUpdated={onUpdated} />
              ) : (
                <p className="text-sm text-slate-600">
                  Current status: <StatusBadge status={f.status} />
                  <span className="mt-2 block text-xs text-slate-500">Only analysts and administrators can change the status.</span>
                </p>
              )}
            </CardBody>
          </Card>

          <Card aria-labelledby="history-heading">
            <CardHeader id="history-heading" title="Status history" />
            <CardBody>
              <History finding={f} />
            </CardBody>
          </Card>
        </div>
      </div>
    </>
  );
}
