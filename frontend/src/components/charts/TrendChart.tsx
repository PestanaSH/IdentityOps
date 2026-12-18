"use client";

import { useEffect, useId, useRef, useState } from "react";
import { formatDate, formatNumber, severityLabel } from "@/lib/format";
import type { TrendPoint } from "@/lib/types";
import { SEVERITIES } from "@/lib/types";
import { niceTicks } from "@/lib/chart";

const HEIGHT = 200;
const M = { top: 16, right: 24, bottom: 36, left: 44 };

/**
 * Findings across assessments: one series (total findings), 2px line, 8px
 * markers with a 2px surface ring, hairline gridlines, crosshair + tooltip on
 * hover/focus, and a data table alternative.
 */
export function TrendChart({ points }: { points: TrendPoint[] }) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(640);
  const [active, setActive] = useState<number | null>(null);
  const tableId = useId();

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      const w = entries[0]?.contentRect.width;
      if (w) setWidth(Math.max(280, Math.floor(w)));
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const sorted = [...points].sort((a, b) => a.collected_at.localeCompare(b.collected_at));
  const max = Math.max(...sorted.map((p) => p.total_findings), 0);
  const ticks = niceTicks(max);
  const yMax = ticks[ticks.length - 1] || 1;
  const innerW = width - M.left - M.right;
  const innerH = HEIGHT - M.top - M.bottom;
  const x = (i: number) => M.left + (sorted.length === 1 ? innerW / 2 : (i / (sorted.length - 1)) * innerW);
  const y = (v: number) => M.top + innerH - (v / yMax) * innerH;
  const path = sorted.map((p, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(p.total_findings).toFixed(1)}`).join(" ");
  const last = sorted[sorted.length - 1];
  const first = sorted[0];
  const labelEvery = Math.max(1, Math.ceil(sorted.length / Math.max(2, Math.floor(innerW / 90))));

  const onMove = (clientX: number) => {
    const svg = wrapRef.current?.querySelector("svg");
    if (!svg || sorted.length === 0) return;
    const rect = svg.getBoundingClientRect();
    const px = clientX - rect.left;
    let best = 0;
    let bestD = Infinity;
    sorted.forEach((_, i) => {
      const d = Math.abs(x(i) - px);
      if (d < bestD) {
        bestD = d;
        best = i;
      }
    });
    setActive(best);
  };

  const activePoint = active !== null ? sorted[active] : null;
  const delta = first && last ? last.total_findings - first.total_findings : 0;

  return (
    <figure>
      <figcaption className="mb-2 text-sm text-slate-600">
        Total findings per assessment.{" "}
        <span className="tabular">
          {delta === 0 ? "No change" : delta < 0 ? `${formatNumber(-delta)} fewer` : `${formatNumber(delta)} more`} since {formatDate(first?.collected_at)}.
        </span>
      </figcaption>
      <div ref={wrapRef} className="relative" onMouseLeave={() => setActive(null)}>
        <svg
          width={width}
          height={HEIGHT}
          role="img"
          aria-label={`Line chart of total findings across ${sorted.length} assessments, from ${formatNumber(first?.total_findings)} to ${formatNumber(last?.total_findings)}. Data table available below.`}
          onMouseMove={(e) => onMove(e.clientX)}
          className="block overflow-visible"
        >
          {ticks.map((t) => (
            <g key={t}>
              <line x1={M.left} x2={width - M.right} y1={y(t)} y2={y(t)} stroke={t === 0 ? "#cbd5e1" : "#e2e8f0"} strokeWidth={1} />
              <text x={M.left - 8} y={y(t)} dy="0.32em" textAnchor="end" className="tabular fill-slate-500 text-[11px]">
                {formatNumber(t)}
              </text>
            </g>
          ))}
          {sorted.map((p, i) =>
            i % labelEvery === 0 || i === sorted.length - 1 ? (
              <text key={p.assessment_id} x={x(i)} y={HEIGHT - M.bottom + 18} textAnchor="middle" className="tabular fill-slate-500 text-[11px]">
                {formatDate(p.collected_at)}
              </text>
            ) : null,
          )}
          {activePoint && active !== null ? <line x1={x(active)} x2={x(active)} y1={M.top} y2={M.top + innerH} stroke="#94a3b8" strokeWidth={1} /> : null}
          <path d={path} fill="none" stroke="var(--color-accent-600)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
          {sorted.map((p, i) => (
            <circle
              key={p.assessment_id}
              cx={x(i)}
              cy={y(p.total_findings)}
              r={active === i ? 5.5 : 4}
              fill="var(--color-accent-600)"
              stroke="#ffffff"
              strokeWidth={2}
              tabIndex={0}
              role="img"
              aria-label={`${p.assessment_name}, ${formatDate(p.collected_at)}: ${formatNumber(p.total_findings)} findings`}
              onFocus={() => setActive(i)}
              onBlur={() => setActive(null)}
              className="cursor-pointer outline-none focus-visible:stroke-accent-800"
            />
          ))}
          {last ? (
            <text x={x(sorted.length - 1)} y={y(last.total_findings) - 12} textAnchor="end" className="tabular fill-slate-900 text-xs font-semibold">
              {formatNumber(last.total_findings)}
            </text>
          ) : null}
        </svg>
        {activePoint && active !== null ? (
          <div
            role="tooltip"
            className="pointer-events-none absolute z-10 w-56 rounded-md border border-slate-200 bg-white p-3 text-xs shadow-lg"
            style={{ left: Math.min(Math.max(0, x(active) - 112), width - 224), top: 0 }}
          >
            <p className="font-semibold break-words text-slate-900">{activePoint.assessment_name}</p>
            <p className="tabular text-slate-500">{formatDate(activePoint.collected_at)}</p>
            <p className="tabular mt-1.5 flex justify-between text-slate-900">
              <span>Total findings</span>
              <span className="font-semibold">{formatNumber(activePoint.total_findings)}</span>
            </p>
            {SEVERITIES.map((s) =>
              activePoint.by_severity[s] ? (
                <p key={s} className="tabular flex justify-between text-slate-600">
                  <span>{severityLabel(s)}</span>
                  <span>{formatNumber(activePoint.by_severity[s])}</span>
                </p>
              ) : null,
            )}
          </div>
        ) : null}
      </div>
      <details className="mt-2">
        <summary className="cursor-pointer text-xs font-medium text-accent-700">Show trend data table</summary>
        <div className="mt-2 overflow-x-auto">
          <table id={tableId} className="min-w-full text-xs">
            <caption className="sr-only">Findings per assessment</caption>
            <thead>
              <tr className="text-left text-slate-600">
                <th scope="col" className="py-1 pr-3 font-medium">Assessment</th>
                <th scope="col" className="py-1 pr-3 font-medium">Collected</th>
                <th scope="col" className="py-1 pr-3 text-right font-medium">Total</th>
                {SEVERITIES.map((s) => (
                  <th key={s} scope="col" className="py-1 pr-3 text-right font-medium">
                    {severityLabel(s)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="tabular">
              {sorted.map((p) => (
                <tr key={p.assessment_id} className="border-t border-slate-100">
                  <th scope="row" className="py-1 pr-3 text-left font-normal break-words text-slate-800">{p.assessment_name}</th>
                  <td className="py-1 pr-3 text-slate-600">{formatDate(p.collected_at)}</td>
                  <td className="py-1 pr-3 text-right font-medium">{formatNumber(p.total_findings)}</td>
                  {SEVERITIES.map((s) => (
                    <td key={s} className="py-1 pr-3 text-right text-slate-600">
                      {formatNumber(p.by_severity[s] ?? 0)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}
