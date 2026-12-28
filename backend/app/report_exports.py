"""Render bounded report data without database or network access."""

import csv
import io
import time
import unicodedata
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Literal
from xml.sax.saxutils import escape

import reportlab
import xlsxwriter
from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Table, TableStyle

from backend.app.report_catalogue import Snapshot

Format = Literal["csv", "xlsx", "pdf"]
FILE_LIMIT = 5 * 1024 * 1024
RENDER_SECONDS = 8
MEDIA = {
    "csv": "text/csv; charset=utf-8",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pdf": "application/pdf",
}
FONT = "BuildTraceReport"
pdfmetrics.registerFont(TTFont(FONT, str(Path(reportlab.__file__).parent / "fonts" / "Vera.ttf")))


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def display(value) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        return _utc(value).isoformat(timespec="seconds")
    return str(value)


def csv_cell(value) -> str:
    cell = display(value)
    start = next(
        (
            char
            for char in unicodedata.normalize("NFKC", cell)
            if not char.isspace() and not unicodedata.category(char).startswith("C")
        ),
        "",
    )
    if cell.startswith(("\t", "\r", "\n")) or start in {"=", "+", "-", "@"}:
        return "'" + cell
    return cell


def _check(deadline: float):
    if time.monotonic() >= deadline:
        raise TimeoutError("Report generation exceeded its time budget")


def _csv(snapshot: Snapshot, deadline: float) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(snapshot.columns)
    for row in snapshot.rows:
        _check(deadline)
        writer.writerow([csv_cell(value) for value in row])
    return output.getvalue().encode("utf-8-sig")


def _filter_caption(filters: dict) -> str:
    if not filters:
        return "All applicable records"
    return ", ".join(
        f"{key.replace('_', ' ').capitalize()}: {value}" for key, value in filters.items()
    )


def _xlsx(snapshot: Snapshot, deadline: float) -> bytes:
    output = io.BytesIO()
    with xlsxwriter.Workbook(
        output,
        {
            "in_memory": True,
            "strings_to_formulas": False,
            "strings_to_urls": False,
        },
    ) as workbook:
        details = workbook.add_worksheet("Report details")
        table = workbook.add_worksheet("Records")
        heading = workbook.add_format(
            {"bg_color": "#214B72", "font_color": "#FFFFFF", "bold": True}
        )
        dates = workbook.add_format({"num_format": "yyyy-mm-dd"})
        times = workbook.add_format({"num_format": "yyyy-mm-dd hh:mm:ss"})
        details.set_column("A:A", 20)
        details.set_column("B:B", 70)
        details.write_row(0, 0, ["Report", snapshot.title], heading)
        details.write_string(1, 0, "Project")
        details.write_string(1, 1, snapshot.project)
        details.write_string(2, 0, "Generated UTC")
        details.write_datetime(2, 1, _utc(snapshot.generated_at).replace(tzinfo=None), times)
        details.write_string(3, 0, "Filters")
        details.write_string(3, 1, _filter_caption(snapshot.filters))
        for index, label in enumerate(snapshot.columns):
            table.set_column(index, index, 56 if label in {"Task", "Milestone"} else 24)
        table.write_row(0, 0, snapshot.columns, heading)
        table.freeze_panes(1, 0)
        table.autofilter(0, 0, len(snapshot.rows), len(snapshot.columns) - 1)
        for index, row in enumerate(snapshot.rows, 1):
            _check(deadline)
            for column, value in enumerate(row):
                if isinstance(value, datetime):
                    table.write_datetime(index, column, _utc(value).replace(tzinfo=None), times)
                elif isinstance(value, date):
                    table.write_datetime(index, column, value, dates)
                elif isinstance(value, int):
                    table.write_number(index, column, value)
                elif value is not None:
                    table.write_string(index, column, display(value))
    return output.getvalue()


def _pdf(snapshot: Snapshot, deadline: float) -> bytes:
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


def render_report(snapshot: Snapshot, format: Format) -> bytes:
    deadline = time.monotonic() + RENDER_SECONDS
    payload = {"csv": _csv, "xlsx": _xlsx, "pdf": _pdf}[format](snapshot, deadline)
    _check(deadline)
    if len(payload) > FILE_LIMIT:
        raise ValueError("Report exceeds the file size limit")
    return payload
