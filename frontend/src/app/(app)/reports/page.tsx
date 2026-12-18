"use client";

import { Suspense } from "react";
import { BarList } from "@/components/charts/BarList";
import { FindingList } from "@/components/findings/FindingList";
import { Badge, SEVERITY_STYLES } from "@/components/ui/Badge";
import { Card, CardBody, CardHeader } from "@/components/ui/Card";
import { Select } from "@/components/ui/Form";
import { PageHeader } from "@/components/ui/PageHeader";
import { EmptyState, ErrorState, LoadingSkeleton } from "@/components/ui/States";
import { downloads, endpoints } from "@/lib/endpoints";
import { categoryLabel, formatDate, formatDateTime, formatNumber, humanize, normalizeSeverityCounts, severityLabel } from "@/lib/format";
import { getString } from "@/lib/query";
import type { ExecutiveReport } from "@/lib/types";
import { useApi } from "@/lib/useApi";
import { useQueryState } from "@/lib/useQueryState";
import { buttonClass } from "@/components/ui/Button";
import { isApiError } from "@/lib/api";

export default function ReportsPage() {
  return (
    <Suspense fallback={null}>
      <ReportsView />
    </Suspense>
  );
}

function ReportsView() {
  const { params, update } = useQueryState();
  const assessmentId = getString(params, "assessment_id");
  const assessments = useApi("report-assessments", (signal) => endpoints.assessments({ page: 1, page_size: 100 }, signal));
  const report = useApi(`exec:${assessmentId}`, (signal) => endpoints.executiveReport(assessmentId || undefined, signal));
  const id = assessmentId || undefined;
  const noAssessment = isApiError(report.error) && report.error.status === 404 && !assessmentId;

  return (
    <>
      <PageHeader
        title="Reports"
        description="Executive summary of the selected assessment, with exportable PDF and CSV reports."
        actions={
          noAssessment ? null : (
          <div className="flex flex-wrap gap-2">
            <a className={buttonClass("primary", "sm")} href={downloads.executivePdf(id)} download>
              Executive PDF
            </a>
            <a className={buttonClass("secondary", "sm")} href={downloads.technicalPdf(id)} download>
              Technical PDF
            </a>
            <a className={buttonClass("secondary", "sm")} href={downloads.findingsCsv(id)} download>
              Findings CSV
            </a>
          </div>
          )
        }
      />
      <div className="mb-6 max-w-md">
        <Select
          label="Assessment"
          placeholder="Latest assessment"
          value={assessmentId}
          onChange={(v) => update({ assessment_id: v })}
          options={(assessments.data?.items ?? [])
            .filter((a) => a.status === "completed")
            .map((a) => ({ value: a.id, label: `${a.name} · ${formatDate(a.collected_at)}${a.is_synthetic ? " · synthetic" : ""}` }))}
        />
      </div>
      {noAssessment ? (
        <EmptyState title="No assessment to report on" description="Run or import an assessment first." />
      ) : report.error ? (
        <ErrorState error={report.error} onRetry={report.reload} />
      ) : !report.data || report.loading ? (
        <LoadingSkeleton rows={10} label="Loading executive summary" />
      ) : (
        <ExecutiveSummary r={report.data} />
      )}
    </>
  );
}

function TextList({ items, ordered }: { items: string[]; ordered?: boolean }) {
  const Tag = ordered ? "ol" : "ul";
  if (items.length === 0) return <p className="text-sm text-slate-600">None.</p>;
  return (
    <Tag className={`${ordered ? "list-decimal" : "list-disc"} space-y-1.5 pl-5 text-sm text-slate-800`}>
      {items.map((t, i) => (
        <li key={i} className="break-words">
          {t}
        </li>
      ))}
    </Tag>
  );
}

function ExecutiveSummary({ r }: { r: ExecutiveReport }) {
  const severity = normalizeSeverityCounts(r.findings_by_severity);
  const totals = Object.entries(r.totals);
  return (
    <article className="space-y-6" aria-label="Executive summary">
      <Card>
        <CardBody className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm text-slate-600">
          <span>
            Organisation: <span className="font-medium text-slate-900">{r.tenant}</span>
          </span>
          <span>
            Assessment: <span className="font-medium text-slate-900">{r.assessment.name}</span>
          </span>
          <span className="tabular">Collected {formatDateTime(r.assessment.collected_at)}</span>
          <span className="tabular">Generated {formatDateTime(r.generated_at)}</span>
          {r.assessment.is_synthetic ? <Badge tone="warning">Synthetic demo data</Badge> : null}
        </CardBody>
      </Card>

      <Card aria-labelledby="km-heading">
        <CardHeader id="km-heading" title="Key messages" />
        <CardBody>
          <TextList items={r.key_messages} />
        </CardBody>
      </Card>

      {totals.length > 0 ? (
        <section aria-label="Totals" className="grid grid-cols-2 gap-4 md:grid-cols-3 xl:grid-cols-5">
          {totals.map(([k, v]) => (
            <div key={k} className="rounded-lg border border-slate-200 bg-white px-4 py-3 shadow-sm">
              <p className="text-xs font-medium text-slate-600">{humanize(k)}</p>
              <p className="mt-1 text-2xl font-semibold text-slate-900">{formatNumber(v)}</p>
            </div>
          ))}
        </section>
      ) : null}

      <div className="grid gap-6 lg:grid-cols-2">
        <Card aria-labelledby="rsev-heading">
          <CardHeader id="rsev-heading" title="Severity distribution" />
          <CardBody>
            <BarList label="Findings by severity" data={severity.map((s) => ({ key: s.key, label: severityLabel(s.key), count: s.count, barClass: SEVERITY_STYLES[s.key].mark }))} />
          </CardBody>
        </Card>
        <Card aria-labelledby="rcat-heading">
          <CardHeader id="rcat-heading" title="Findings by category" />
          <CardBody>
            <BarList label="Findings by category" data={[...r.findings_by_category].sort((a, b) => b.count - a.count).map((c) => ({ key: c.key, label: categoryLabel(c.key), count: c.count }))} />
          </CardBody>
        </Card>
      </div>

      <Card aria-labelledby="rule-heading">
        <CardHeader id="rule-heading" title="Findings by rule" />
        <div className="overflow-x-auto">
          <table className="min-w-full text-sm">
            <caption className="sr-only">Findings by detection rule</caption>
            <thead className="bg-slate-50 text-left text-xs font-semibold tracking-wide text-slate-600 uppercase">
              <tr>
                <th scope="col" className="px-5 py-2">
                  Rule
                </th>
                <th scope="col" className="px-5 py-2">
                  Name
                </th>
                <th scope="col" className="px-5 py-2 text-right">
                  Findings
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {r.findings_by_rule.map((row, i) => (
                <tr key={String(row.rule_id ?? i)}>
                  <td className="px-5 py-2 font-mono text-xs">{String(row.rule_id ?? "—")}</td>
                  <td className="px-5 py-2">{String(row.name ?? "—")}</td>
                  <td className="tabular px-5 py-2 text-right">{formatNumber(typeof row.count === "number" ? row.count : null)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      <Card aria-labelledby="rtop-heading">
        <CardHeader id="rtop-heading" title="Top findings" />
        {r.top_findings.length === 0 ? (
          <CardBody>
            <p className="text-sm text-slate-600">No findings.</p>
          </CardBody>
        ) : (
          <FindingList findings={r.top_findings} label="Top findings" />
        )}
      </Card>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card aria-labelledby="rec-heading">
          <CardHeader id="rec-heading" title="Recommendations" />
          <CardBody>
            <TextList items={r.recommendations} ordered />
          </CardBody>
        </Card>
        <Card aria-labelledby="meth-heading">
          <CardHeader id="meth-heading" title="Methodology" />
          <CardBody>
            <TextList items={r.methodology} />
          </CardBody>
        </Card>
        <Card aria-labelledby="lim-heading">
          <CardHeader id="lim-heading" title="Limitations" />
          <CardBody>
            <TextList items={r.limitations} />
          </CardBody>
        </Card>
      </div>
    </article>
  );
}
