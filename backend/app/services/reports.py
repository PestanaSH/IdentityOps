"""Executive / technical reports, CSV and PDF exports.

Export security:
* Generated in memory and streamed; never written to disk or a shared location.
* CSV cells are neutralised against formula injection (CWE-1236): values beginning with = + - @ TAB CR
  are prefixed with a single quote.
* Every string placed into a ReportLab Paragraph is XML-escaped, because Paragraph interprets markup and
  directory attributes are attacker-influenceable.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from collections import Counter
from datetime import datetime
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection.registry import RULE_CLASSES
from app.detection.scoring import CONFIDENCE_FACTOR, SEVERITY_WEIGHT
from app.domain import SEVERITY_ORDER, Severity
from app.models import Assessment, Finding
from app.models.base import utcnow
from app.services import metrics

TECHNICAL_PDF_MAX_FINDINGS = 2000

LIMITATIONS = [
    "Findings reflect a point-in-time snapshot taken when the data was collected.",
    "lastLogonTimestamp is replicated with a delay of up to ~14 days; inactivity is approximate.",
    "Rules use only the attributes that were collected. Attributes marked 'not collected' are unknown, "
    "and rules that need them do not fire. Absence of a finding is not proof of absence of risk.",
    "Privilege analysis covers membership in well-known privileged groups (including nesting). It does "
    "not evaluate ACL-based delegation, GPO rights, Kerberos delegation or attack paths.",
    "Severity and score are a transparent prioritisation aid, not an industry-certified risk metric.",
    "No finding indicates that an account is compromised; findings identify items to investigate.",
]

RECOMMENDATIONS = [
    "Triage critical and high findings first, starting with Tier 0 privileged accounts.",
    "Assign an accountable owner to every privileged and service account.",
    "Disable or remove accounts confirmed as unused through your joiner-mover-leaver process.",
    "Run a recurring assessment (e.g. monthly) to track whether risk is trending down.",
    "Record accepted risks with a justification so that they are carried over and reviewed later.",
]


def csv_safe(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, dict | list):
        value = json.dumps(value, default=str, separators=(",", ":"))
    s = str(value)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def _findings(db: Session, tenant_id: uuid.UUID, assessment_id: uuid.UUID) -> list[Finding]:
    return list(
        db.scalars(
            select(Finding)
            .where(Finding.tenant_id == tenant_id, Finding.assessment_id == assessment_id)
            .order_by(
                Finding.score.desc(),
                metrics.severity_rank_expr().desc(),
                Finding.rule_id,
                Finding.object_label,
            )
        )
    )


def executive_data(db: Session, tenant_name: str, tenant_id: uuid.UUID, a: Assessment) -> dict[str, Any]:
    counts = metrics.identity_counts(db, tenant_id, a.id)
    sev = metrics.severity_distribution(db, tenant_id, a.id)
    cat = metrics.finding_counts(db, tenant_id, a.id, Finding.category)
    findings = _findings(db, tenant_id, a.id)
    by_rule = Counter(f.rule_id for f in findings)
    rule_names = {c.rule_id: c.name for c in RULE_CLASSES}
    open_n = metrics.open_findings(db, tenant_id, a.id)
    sev_d = dict(sev)
    priv_findings = {f.object_guid for f in findings if f.rule_id == "IO-AD-003"}
    key_messages = [
        f"{counts['total_identities']} user accounts assessed in {a.environment_id}; "
        f"{counts['enabled_identities']} enabled, {counts['disabled_identities']} disabled.",
        f"{len(findings)} findings detected, {open_n} still open or under investigation.",
        f"{sev_d.get('critical', 0)} critical and {sev_d.get('high', 0)} high severity findings require "
        "priority investigation.",
        f"{counts['privileged_identities']} accounts hold privileged group membership "
        f"({len(priv_findings)} reported by IO-AD-003).",
    ]
    if a.is_synthetic:
        key_messages.insert(0, "SYNTHETIC DATA: this report was generated from a demo dataset.")
    methodology = [
        f"Ruleset {a.ruleset_version}: {len(RULE_CLASSES)} deterministic rules evaluated against the "
        "collected snapshot (see rule list).",
        "score = severity_weight x confidence_factor; severity weights "
        + ", ".join(f"{s.value}={SEVERITY_WEIGHT[s]}" for s in reversed(SEVERITY_ORDER))
        + "; confidence factors "
        + ", ".join(f"{c.value}={f}" for c, f in CONFIDENCE_FACTOR.items())
        + ".",
        "Severity starts at each rule's base severity and is shifted by explicit, documented adjustments "
        "(e.g. +1 for privileged accounts). Each finding carries its own score breakdown.",
        "Collector: " + f"{a.collector_name} {a.collector_version}, contract {a.contract_version}.",
    ]
    not_collected = sorted(
        {
            "enabled",
            "last_logon",
            "password_last_set",
            "account_expires",
            "when_created",
            "manager",
            "owner",
            "department",
            "title",
            "user_principal_name",
            "display_name",
            "description",
            "admin_count",
            "object_sid",
        }
        - set(a.collected_attributes)
    )
    limitations = list(LIMITATIONS)
    if not_collected:
        limitations.append("Attributes not collected in this assessment: " + ", ".join(not_collected) + ".")
    return {
        "generated_at": utcnow(),
        "tenant": tenant_name,
        "assessment": a,
        "totals": {**counts, "findings": len(findings), "open_findings": open_n},
        "findings_by_severity": [{"key": k, "count": n} for k, n in sev],
        "findings_by_category": [{"key": k, "count": n} for k, n in sorted(cat, key=lambda x: -x[1])],
        "findings_by_rule": [
            {"rule_id": r, "name": rule_names.get(r, r), "count": by_rule.get(r, 0)}
            for r in sorted(rule_names)
        ],
        "top_findings": metrics.top_findings(db, tenant_id, a.id, 10),
        "key_messages": key_messages,
        "methodology": methodology,
        "limitations": limitations,
        "recommendations": RECOMMENDATIONS,
    }


CSV_COLUMNS = [
    "finding_id",
    "rule_id",
    "rule_version",
    "severity",
    "confidence",
    "score",
    "status",
    "category",
    "object_type",
    "object_label",
    "sam_account_name",
    "distinguished_name",
    "title",
    "description",
    "recommendation",
    "detected_at",
    "evidence_json",
]


def findings_csv(db: Session, tenant_id: uuid.UUID, a: Assessment) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for f in _findings(db, tenant_id, a.id):
        ident = f.evidence.get("identity", {}) if isinstance(f.evidence, dict) else {}
        w.writerow(
            [
                csv_safe(v)
                for v in (
                    f.id,
                    f.rule_id,
                    f.rule_version,
                    f.severity.value,
                    f.confidence.value,
                    f.score,
                    f.status.value,
                    f.category.value,
                    f.object_type.value,
                    f.object_label,
                    ident.get("sam_account_name"),
                    ident.get("distinguished_name"),
                    f.title,
                    f.description,
                    f.recommendation,
                    f.detected_at.isoformat(),
                    f.evidence,
                )
            ]
        )
    return buf.getvalue()


# ------------------------------------------------------------------------------------------- PDF
_SEV_COLORS = {
    "critical": colors.HexColor("#991b1b"),
    "high": colors.HexColor("#c2410c"),
    "medium": colors.HexColor("#a16207"),
    "low": colors.HexColor("#1d4ed8"),
    "informational": colors.HexColor("#475569"),
}


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("t", parent=base["Title"], fontSize=20, spaceAfter=6, alignment=0),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=13, spaceBefore=10, spaceAfter=4),
        "h3": ParagraphStyle("h3", parent=base["Heading3"], fontSize=10.5, spaceBefore=6, spaceAfter=2),
        "body": ParagraphStyle("b", parent=base["BodyText"], fontSize=9, leading=12),
        "small": ParagraphStyle(
            "s", parent=base["BodyText"], fontSize=7.5, leading=9.5, textColor=colors.HexColor("#334155")
        ),
        "banner": ParagraphStyle("banner", parent=base["BodyText"], fontSize=9, textColor=colors.white),
    }


def _p(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(escape("" if text is None else str(text)), style)


def _table(rows: list[list[Any]], widths: list[float], header: bool = True) -> Table:
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]
    if header:
        style += [
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ]
    t.setStyle(TableStyle(style))
    return t


def _header_block(s: dict[str, ParagraphStyle], data: dict[str, Any], title: str) -> list[Any]:
    a: Assessment = data["assessment"]
    story: list[Any] = [_p(title, s["title"])]
    if a.is_synthetic:
        banner = Table(
            [[_p("SYNTHETIC DEMO DATA - NOT A REAL ENVIRONMENT", s["banner"])]], colWidths=[165 * mm]
        )
        banner.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#7c2d12"))]))
        story += [banner, Spacer(1, 4)]
    meta = [
        ["Organisation", data["tenant"]],
        ["Environment", a.environment_id],
        ["Assessment", a.name],
        ["Data collected", a.collected_at.strftime("%Y-%m-%d %H:%M UTC")],
        ["Report generated", data["generated_at"].strftime("%Y-%m-%d %H:%M UTC")],
        ["Ruleset", a.ruleset_version or "-"],
    ]
    story.append(
        _table([[_p(k, s["body"]), _p(v, s["body"])] for k, v in meta], [45 * mm, 120 * mm], header=False)
    )
    return story


def _summary_section(s: dict[str, ParagraphStyle], data: dict[str, Any]) -> list[Any]:
    t = data["totals"]
    story: list[Any] = [_p("Summary", s["h2"])]
    story += [_p("- " + m, s["body"]) for m in data["key_messages"]]
    story.append(Spacer(1, 6))
    kpis = [
        ["Identities", "Enabled", "Disabled", "Privileged", "Findings", "Open"],
        [
            t["total_identities"],
            t["enabled_identities"],
            t["disabled_identities"],
            t["privileged_identities"],
            t["findings"],
            t["open_findings"],
        ],
    ]
    story.append(_table(kpis, [27.5 * mm] * 6))
    story.append(_p("Severity distribution", s["h3"]))
    sev_rows: list[list[Any]] = [["Severity", "Findings"]]
    sev_rows += [[x["key"].capitalize(), x["count"]] for x in data["findings_by_severity"]]
    sev_t = _table(sev_rows, [40 * mm, 25 * mm])
    for idx, x in enumerate(data["findings_by_severity"], start=1):
        sev_t.setStyle(
            TableStyle([("TEXTCOLOR", (0, idx), (0, idx), _SEV_COLORS.get(x["key"], colors.black))])
        )
    story.append(sev_t)
    story.append(_p("Findings by rule", s["h3"]))
    story.append(
        _table(
            [["Rule", "Name", "Findings"]]
            + [[r["rule_id"], _p(r["name"], s["small"]), r["count"]] for r in data["findings_by_rule"]],
            [25 * mm, 115 * mm, 25 * mm],
        )
    )
    return story


def _top_section(s: dict[str, ParagraphStyle], data: dict[str, Any]) -> list[Any]:
    rows: list[list[Any]] = [["Severity", "Score", "Rule", "Account", "Finding"]]
    for f in data["top_findings"]:
        rows.append(
            [
                f.severity.value.capitalize(),
                f"{f.score:.0f}",
                f.rule_id,
                _p(f.object_label, s["small"]),
                _p(f.title, s["small"]),
            ]
        )
    return [_p("Top open findings", s["h2"]), _table(rows, [20 * mm, 14 * mm, 22 * mm, 40 * mm, 69 * mm])]


def _closing(s: dict[str, ParagraphStyle], data: dict[str, Any]) -> list[Any]:
    story: list[Any] = [_p("Recommendations", s["h2"])]
    story += [_p("- " + r, s["body"]) for r in data["recommendations"]]
    story.append(_p("Methodology", s["h2"]))
    story += [_p("- " + m, s["body"]) for m in data["methodology"]]
    story.append(_p("Limitations", s["h2"]))
    story += [_p("- " + m, s["body"]) for m in data["limitations"]]
    return story


def _build(story: list[Any], title: str) -> bytes:
    buf = io.BytesIO()

    def footer(canvas: Any, doc: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(15 * mm, 10 * mm, "IdentityOps - CONFIDENTIAL - contains directory account data")
        canvas.drawRightString(195 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=18 * mm,
        title=title,
        author="IdentityOps",
    )
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def executive_pdf(data: dict[str, Any]) -> bytes:
    s = _styles()
    story = _header_block(s, data, "Identity Risk Assessment - Executive Summary")
    story += _summary_section(s, data) + _top_section(s, data) + _closing(s, data)
    return _build(story, "IdentityOps Executive Summary")


def _evidence_lines(evidence: dict[str, Any]) -> list[str]:
    lines = []
    for k, v in evidence.items():
        if k in ("identity", "rule_parameters"):
            continue
        txt = json.dumps(v, default=str) if isinstance(v, dict | list) else str(v)
        lines.append(f"{k}: {txt[:400]}{'...' if len(txt) > 400 else ''}")
    return lines


def technical_pdf(db: Session, data: dict[str, Any], tenant_id: uuid.UUID) -> bytes:
    s = _styles()
    a: Assessment = data["assessment"]
    story = _header_block(s, data, "Identity Risk Assessment - Technical Findings Report")
    story += _summary_section(s, data)
    story.append(PageBreak())
    story.append(_p("Detailed findings", s["h2"]))
    all_findings = _findings(db, tenant_id, a.id)
    findings = all_findings[:TECHNICAL_PDF_MAX_FINDINGS]
    if len(all_findings) > len(findings):
        story.append(
            _p(
                f"Showing the {len(findings)} highest-scoring of {len(all_findings)} findings. "
                "Use the CSV export for the complete list.",
                s["body"],
            )
        )
    for sev in reversed(SEVERITY_ORDER):
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        story.append(_p(f"{sev.value.capitalize()} ({len(group)})", s["h3"]))
        for f in group:
            ident = f.evidence.get("identity", {})
            block: list[Any] = [
                _p(f"[{f.rule_id} v{f.rule_version}] {f.title}", s["body"]),
                _p(
                    f"Account: {f.object_label} ({ident.get('sam_account_name', '-')}) | "
                    f"Severity: {f.severity.value} | Confidence: {f.confidence.value} | Score: {f.score} | "
                    f"Status: {f.status.value}",
                    s["small"],
                ),
                _p(f"DN: {ident.get('distinguished_name', '-')}", s["small"]),
                _p(f.description, s["small"]),
            ]
            block += [_p("Evidence - " + line, s["small"]) for line in _evidence_lines(f.evidence)]
            block += [_p("Recommended investigation: " + f.recommendation, s["small"]), Spacer(1, 5)]
            story.append(KeepTogether(block))
    story.append(PageBreak())
    story += _closing(s, data)
    return _build(story, "IdentityOps Technical Report")


def severity_label(sev: Severity) -> str:
    return sev.value.capitalize()


def report_filename(a: Assessment, kind: str, ext: str, now: datetime | None = None) -> str:
    stamp = (now or utcnow()).strftime("%Y%m%d")
    env = "".join(ch for ch in a.environment_id if ch.isalnum() or ch in "-.")[:60] or "environment"
    return f"identityops-{kind}-{env}-{stamp}.{ext}"
