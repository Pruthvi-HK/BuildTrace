"""Render bounded report data without database or network access."""

import csv
import io
import time
import unicodedata
from datetime import UTC, date, datetime
from typing import Literal

import xlsxwriter

from backend.app.report_catalogue import Snapshot

Format = Literal["csv", "xlsx", "pdf"]
FILE_LIMIT = 5 * 1024 * 1024
RENDER_SECONDS = 8
MEDIA = {
    "csv": "text/csv; charset=utf-8",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pdf": "application/pdf",
}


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


def render_report(snapshot: Snapshot, format: Format) -> bytes:
    deadline = time.monotonic() + RENDER_SECONDS
    if format == "pdf":
        from backend.app.report_pdf import render_pdf

        payload = render_pdf(snapshot, deadline)
    else:
        payload = {"csv": _csv, "xlsx": _xlsx}[format](snapshot, deadline)
    _check(deadline)
    if len(payload) > FILE_LIMIT:
        raise ValueError("Report exceeds the file size limit")
    return payload
