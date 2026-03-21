from io import BytesIO
from typing import Iterable

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether
from xml.sax.saxutils import escape

from app.models.scan import Scan, Finding


def _severity_hex(severity: str) -> str:
    mapping = {
        "Critical": "#ef4444",
        "High": "#f97316",
        "Medium": "#eab308",
        "Low": "#22c55e",
        "Info": "#3b82f6",
    }
    return mapping.get(severity, "#94a3b8")


def _severity_label(severity: str) -> Paragraph:
    sev = escape(severity or "Unknown")
    bg = _severity_hex(severity)
    # Use a small "pill" via table cell background
    return Paragraph(
        f"<font color='#0b1220'><b>{sev}</b></font>",
        ParagraphStyle(
            name="sev",
            fontName="Helvetica",
            fontSize=8,
            leading=10,
            spaceBefore=0,
            spaceAfter=0,
        ),
    )


def _risk_badge(score: int | None) -> Paragraph:
    s = int(score or 0)
    if s >= 90:
        color = "#ef4444"
    elif s >= 75:
        color = "#f97316"
    elif s >= 50:
        color = "#eab308"
    elif s >= 25:
        color = "#22c55e"
    else:
        color = "#3b82f6"
    return Paragraph(
        f"<font color='{color}'><b>{s}</b></font>",
        ParagraphStyle(name="risk", fontName="Helvetica", fontSize=9, leading=11),
    )


def _header_footer(canvas, doc, title: str) -> None:
    canvas.saveState()
    width, height = A4
    # Header bar
    canvas.setFillColor(colors.HexColor("#0b1220"))
    canvas.rect(0, height - 18 * mm, width, 18 * mm, stroke=0, fill=1)
    canvas.setFillColor(colors.white)
    canvas.setFont("Helvetica-Bold", 10)
    canvas.drawString(12 * mm, height - 11.5 * mm, title)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#cbd5e1"))
    canvas.drawRightString(width - 12 * mm, height - 11.5 * mm, "API Security Scanner")

    # Footer
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.setFont("Helvetica", 8)
    canvas.drawString(12 * mm, 10 * mm, "Confidential – generated for authorized security testing only.")
    canvas.drawRightString(width - 12 * mm, 10 * mm, f"Page {doc.page}")
    canvas.restoreState()


def build_report_pdf(scan: Scan, findings: Iterable[Finding]) -> bytes:
    buffer = BytesIO()
    title = f"API Security Scan Report #{scan.id}"
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        title=title,
        leftMargin=14 * mm,
        rightMargin=14 * mm,
        topMargin=24 * mm,
        bottomMargin=18 * mm,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "title",
        parent=styles["Title"],
        fontName="Helvetica-Bold",
        fontSize=18,
        leading=22,
        textColor=colors.HexColor("#0b1220"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "subtitle",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#334155"),
        spaceAfter=10,
    )
    heading_style = ParagraphStyle(
        "h2",
        parent=styles["Heading2"],
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=16,
        textColor=colors.HexColor("#0b1220"),
        spaceBefore=10,
        spaceAfter=6,
    )
    normal_style = ParagraphStyle(
        "body",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=10,
        leading=14,
        textColor=colors.HexColor("#0f172a"),
    )
    small_style = ParagraphStyle(
        "small",
        parent=normal_style,
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#0f172a"),
    )
    muted_style = ParagraphStyle(
        "muted",
        parent=small_style,
        textColor=colors.HexColor("#475569"),
    )

    story = []

    story.append(Paragraph(title, title_style))
    story.append(Paragraph("Human-readable vulnerability report with risk scoring and remediation guidance.", subtitle_style))

    # Scan summary
    story.append(Paragraph("Scan Summary", heading_style))
    summary_table = Table(
        [
            ["Target URL", Paragraph(f"<b>{escape(scan.target_url)}</b>", small_style)],
            ["HTTP Method", Paragraph(f"<b>{escape(scan.method)}</b>", small_style)],
            ["Status", Paragraph(f"<b>{escape(scan.status)}</b>", small_style)],
        ],
        colWidths=[26 * mm, None],
        hAlign="LEFT",
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("TEXTCOLOR", (0, 0), (0, -1), colors.HexColor("#334155")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(summary_table)
    story.append(Spacer(1, 8))

    findings_list = list(findings)
    if not findings_list:
        story.append(Paragraph("No findings were reported for this scan.", normal_style))
    else:
        # Summary table with counts per severity
        counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
        for f in findings_list:
            if f.severity in counts:
                counts[f.severity] += 1
        total = sum(counts.values())
        story.append(
            Paragraph(
                f"Total findings: <b>{total}</b>. Severity distribution:",
                muted_style,
            )
        )
        sev_data = [["Severity", "Count"]]
        for sev in ["Critical", "High", "Medium", "Low", "Info"]:
            sev_data.append(
                [
                    Paragraph(f"<b>{escape(sev)}</b>", small_style),
                    Paragraph(str(counts[sev]), small_style),
                ]
            )
        sev_table = Table(sev_data, colWidths=[35 * mm, 18 * mm], hAlign="LEFT")
        sev_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1220")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#ffffff"), colors.HexColor("#f8fafc")]),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(sev_table)
        story.append(Spacer(1, 10))

        # Detailed findings
        story.append(Paragraph("Detailed Findings", heading_style))
        story.append(Paragraph("Click-through interactivity is available in the web dashboard; this PDF is optimized for printing and sharing.", muted_style))
        story.append(Spacer(1, 8))

        # Professional table: one row per finding
        header = [
            Paragraph("<b>Vulnerability</b>", small_style),
            Paragraph("<b>Severity</b>", small_style),
            Paragraph("<b>Risk</b>", small_style),
            Paragraph("<b>CWE</b>", small_style),
            Paragraph("<b>Evidence</b>", small_style),
            Paragraph("<b>Fix suggestion</b>", small_style),
        ]
        rows = [header]
        for f in findings_list:
            rows.append(
                [
                    Paragraph(escape(f.name), small_style),
                    _severity_label(f.severity),
                    _risk_badge(getattr(f, "risk_score", 0)),
                    Paragraph(escape(f.cwe_id), small_style),
                    Paragraph(escape((f.evidence or "")[:240] or "—"), small_style),
                    Paragraph(escape((getattr(f, "fix_suggestion", None) or "")[:240] or "—"), small_style),
                ]
            )

        # Column widths tuned for A4 portrait
        col_widths = [42 * mm, 20 * mm, 12 * mm, 16 * mm, 48 * mm, 48 * mm]
        findings_table = Table(rows, colWidths=col_widths, repeatRows=1, hAlign="LEFT")
        findings_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0b1220")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 9),
                    ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#ffffff"), colors.HexColor("#f8fafc")]),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )

        story.append(KeepTogether([findings_table]))

    doc.build(
        story,
        onFirstPage=lambda c, d: _header_footer(c, d, title),
        onLaterPages=lambda c, d: _header_footer(c, d, title),
    )
    buffer.seek(0)
    return buffer.read()

