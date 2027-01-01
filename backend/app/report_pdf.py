"""Render the PDF format for the full deployment."""

import io
import unicodedata
from pathlib import Path
from xml.sax.saxutils import escape

import reportlab
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Table, TableStyle

from backend.app.report_catalogue import Snapshot
from backend.app.report_exports import _check, _filter_caption, display

FONT = "BuildTraceReport"
pdfmetrics.registerFont(TTFont(FONT, str(Path(reportlab.__file__).parent / "fonts" / "Vera.ttf")))


def render_pdf(snapshot: Snapshot, deadline: float) -> bytes:
    output = io.BytesIO()
    ink, blueprint, paper, slate = map(HexColor, ("#192A3C", "#214B72", "#F1F5F8", "#526476"))
    doc = SimpleDocTemplate(
        output,
        pagesize=landscape(A4),
        title=snapshot.title,
        author="BuildTrace",
        leftMargin=36,
        rightMargin=36,
        topMargin=32,
        bottomMargin=36,
    )
    normal = ParagraphStyle(
        "report", fontName=FONT, fontSize=9, leading=12, textColor=ink, splitLongWords=True
    )
    heading = ParagraphStyle("heading", parent=normal, textColor=HexColor("#FFFFFF"))
    title = ParagraphStyle("title", parent=normal, fontSize=22, leading=27, spaceAfter=10)
    meta = ParagraphStyle("meta", parent=normal, textColor=slate, spaceAfter=6)

    def cell(value, style=normal):
        text = display(value)
        text = "".join(
            char if char in "\n\t" or not unicodedata.category(char).startswith("C") else " "
            for char in text
        )
        return Paragraph(escape(text) if text else "&#160;", style)

    fields = (
        snapshot.project,
        f"Generated {display(snapshot.generated_at)}",
        "Filters "
        + (_filter_caption(snapshot.filters) if snapshot.filters else "All applicable records"),
    )
    story = [cell(snapshot.title, title), *(cell(field, meta) for field in fields)]
    rows = [[cell(value, heading) for value in snapshot.columns]]
    for row in snapshot.rows:
        _check(deadline)
        rows.append([cell(value) for value in row])
    weights = [
        2.2
        if label in {"Task", "Milestone"}
        else 1.3
        if label in {"Assignee", "Actor", "Member", "Submission"}
        else 1
        for label in snapshot.columns
    ]
    table = Table(
        rows, colWidths=[doc.width * weight / sum(weights) for weight in weights], repeatRows=1
    )
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), blueprint),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [paper, HexColor("#FFFFFF")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(table)
    if not snapshot.rows:
        story.append(cell("No matching records", meta))

    def page_number(canvas, document):
        _check(deadline)
        canvas.setFont(FONT, 9)
        canvas.setFillColor(slate)
        canvas.drawString(36, 20, f"BuildTrace   |   Page {document.page}")

    doc.build(story, onFirstPage=page_number, onLaterPages=page_number)
    return output.getvalue()
