"""
PDF export service (FR-07: Export Report -> PDF and JSON).

Builds a real, structured PDF document (via ReportLab) mirroring the
Results Dashboard layout described in report section 3.7 (Severity
Summary / Technical Analysis / Remediation Guide, OWASP + CWE badges,
references).
"""
from __future__ import annotations

import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    ListFlowable,
    ListItem,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.schemas.vulnerability import InterpretationReport

def _safe_markup(text: str) -> str:
    """Escape &, < and > before handing text to ReportLab's Paragraph,
    which parses its content as a restricted XML-like markup language -
    any unescaped &, < or > (plausible in AI-generated technical text,
    e.g. "if x < 5 && y > 3", a URL query string, or a code snippet) would
    otherwise raise an XML parse error and crash PDF export entirely.
    Applied to every AI-generated or user/NVD-supplied string before it
    reaches Paragraph(); literal newlines are converted to <br/> AFTER
    escaping, so that tag itself survives."""
    return escape(text).replace("\n", "<br/>")


_SEVERITY_COLORS = {
    "Critical": colors.HexColor("#B91C1C"),
    "High": colors.HexColor("#C2410C"),
    "Medium": colors.HexColor("#B45309"),
    "Low": colors.HexColor("#15803D"),
    "None": colors.HexColor("#4B5563"),
    "Unknown": colors.HexColor("#4B5563"),
}


def render_report_pdf(report: InterpretationReport) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        topMargin=1.5 * cm,
        bottomMargin=1.5 * cm,
        leftMargin=1.5 * cm,
        rightMargin=1.5 * cm,
        title=report.title,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ReportTitle", parent=styles["Title"], fontSize=18, spaceAfter=6)
    heading_style = ParagraphStyle(
        "SectionHeading", parent=styles["Heading2"], textColor=colors.HexColor("#1E3A8A"), spaceBefore=14
    )
    body_style = ParagraphStyle("Body", parent=styles["BodyText"], leading=15)
    meta_style = ParagraphStyle("Meta", parent=styles["BodyText"], textColor=colors.HexColor("#4B5563"))

    story = []
    story.append(Paragraph("AI-Powered Security Vulnerability Interpretation Assistant", meta_style))
    story.append(Paragraph(report.title, title_style))
    story.append(
        Paragraph(
            f"Generated: {report.generated_at.strftime('%Y-%m-%d %H:%M UTC')} &nbsp;|&nbsp; "
            f"AI Engine: {report.ai_provider} ({report.ai_model}) &nbsp;|&nbsp; "
            f"Response time: {report.response_time_ms} ms",
            meta_style,
        )
    )
    story.append(HRFlowable(width="100%", color=colors.HexColor("#D1D5DB"), spaceBefore=8, spaceAfter=10))

    if report.cvss:
        severity_color = _SEVERITY_COLORS.get(report.cvss.severity, colors.grey)
        score_table = Table(
            [[
                Paragraph(f"<b>CVSS {report.cvss.version}</b>", body_style),
                Paragraph(f"<b>{report.cvss.base_score} / 10</b>", body_style),
                Paragraph(f"<b>{report.cvss.severity.upper()}</b>", body_style),
                Paragraph(report.cvss.vector, meta_style),
            ]],
            colWidths=[3 * cm, 3 * cm, 3 * cm, 8 * cm],
        )
        score_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (2, 0), (2, 0), severity_color),
                    ("TEXTCOLOR", (2, 0), (2, 0), colors.white),
                    ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#D1D5DB")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#D1D5DB")),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(score_table)
        story.append(Spacer(1, 10))

        story.append(Paragraph("CVSS Metric Breakdown", heading_style))
        metric_rows = [["Metric", "Value", "Meaning"]]
        for m in report.cvss.metrics:
            metric_rows.append([m.name, m.value_label, m.explanation])
        metric_table = Table(metric_rows, colWidths=[4 * cm, 3 * cm, 10 * cm])
        metric_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E3A8A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D1D5DB")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F3F4F6")]),
                ]
            )
        )
        story.append(metric_table)

    story.append(Paragraph("Severity Summary", heading_style))
    story.append(Paragraph(_safe_markup(report.severity_summary), body_style))

    story.append(Paragraph("Technical Analysis", heading_style))
    story.append(Paragraph(_safe_markup(report.technical_analysis), body_style))

    story.append(Paragraph("Remediation Guide", heading_style))
    story.append(Paragraph(_safe_markup(report.remediation_guide), body_style))

    if report.owasp_mapping:
        story.append(Paragraph("OWASP Top 10:2021 Mapping", heading_style))
        story.append(
            Paragraph(
                f"<b>{escape(report.owasp_mapping.category_id)} - "
                f"{escape(report.owasp_mapping.category_name)}</b>"
                + (f" (CWE: {escape(report.cwe.cwe_id)})" if report.cwe else ""),
                body_style,
            )
        )
        story.append(Paragraph(_safe_markup(report.owasp_mapping.explanation), body_style))

    if report.references:
        story.append(Paragraph("References &amp; Official Advisories", heading_style))
        items = [
            ListItem(Paragraph(
                f"{escape(ref.source) + ': ' if ref.source else ''}{escape(ref.url)}", body_style
            ))
            for ref in report.references
        ]
        story.append(ListFlowable(items, bulletType="bullet"))

    doc.build(story)
    return buffer.getvalue()
