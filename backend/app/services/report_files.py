"""Turns a stored report into a PDF or CSV file."""

from collections.abc import Iterator
from typing import Any

from fpdf import FPDF
from fpdf.fonts import FontFace

from app.domain.csv_text import csv_text
from app.domain.riyadh import riyadh
from app.models.operations import Report

# From the Debian package fonts-dejavu-core (see the Dockerfile). Contains Latin and Arabic letters.
FONTS = "/usr/share/fonts/truetype/dejavu"
# A PDF is for reading. The CSV file contains every row and the complete texts.
PDF_ROWS = 200
PDF_CELL = 200


def _head(report: Report) -> list[list[str]]:
    coverage = report.coverage_summary or {}
    return [
        ["Scope", coverage.get("scope", "Unknown")],
        ["Period (Riyadh time)", f"{riyadh(report.period_start)} to {riyadh(report.period_end)}"],
        ["Generated (Riyadh time)", riyadh(report.generated_at)],
        ["Classification", (report.classification or "internal").capitalize()],
    ]


def _sections(report: Report) -> list[dict[str, Any]]:
    return (report.summary or {}).get("sections", [])


def _figures(content: dict[str, Any] | None) -> list[list[str]]:
    return (content or {}).get("figures", [])


def _limitations(report: Report) -> list[str]:
    return (report.coverage_summary or {}).get("limitations", [])


def as_csv(report: Report) -> bytes:
    def rows() -> Iterator[list[Any]]:
        yield [report.report_title]
        yield from _head(report)
        for title, figures in (
            ("Risk and remediation", _figures(report.summary)),
            ("Coverage and data age", _figures(report.coverage_summary)),
        ):
            yield []
            yield [title]
            yield from figures
        yield []
        yield ["Known limitations"]
        yield from ([text] for text in _limitations(report))
        for section in _sections(report):
            yield []
            yield [section["title"], f"{section['total']} records"]
            yield section["columns"]
            yield from section["rows"]

    return csv_text(rows()).encode()


class _Document(FPDF):
    label = ""

    def footer(self) -> None:
        self.set_y(-12)
        self.set_font("dejavu", size=7)
        self.set_text_color(90)
        self.cell(0, 5, f"{self.label}   Page {self.page_no()}", align="C")


def as_pdf(report: Report) -> bytes:
    pdf = _Document(orientation="landscape", format="A4")
    pdf.add_font("dejavu", style="", fname=f"{FONTS}/DejaVuSans.ttf")
    pdf.add_font("dejavu", style="B", fname=f"{FONTS}/DejaVuSans-Bold.ttf")
    pdf.set_text_shaping(True)  # joins Arabic letters and orders them from right to left
    pdf.set_auto_page_break(True, margin=16)
    title = report.report_title or "Report"
    pdf.label = f"TAW Guardian AI   {title}   {(report.classification or 'internal').capitalize()}"
    pdf.set_title(title)
    pdf.set_lang("en")
    if report.generated_at:
        pdf.set_creation_date(report.generated_at)
    pdf.add_page()

    def text(value: str, size: int = 9, *, bold: bool = False, space: int = 0) -> None:
        pdf.set_font("dejavu", style="B" if bold else "", size=size)
        if space:
            pdf.ln(space)
        pdf.multi_cell(0, size * 0.55, value, new_x="LMARGIN", new_y="NEXT")

    def table(rows: list[list[str]], *, heading: bool, widths: tuple[int, ...] | None = None) -> None:
        pdf.set_font("dejavu", size=7 if heading else 8)
        style = FontFace(emphasis="BOLD", fill_color=(232, 236, 241))
        with pdf.table(
            col_widths=widths,
            first_row_as_headings=heading,
            headings_style=style,
            line_height=4,
            padding=1,
            text_align="LEFT",
        ) as grid:
            for values in rows:
                row = grid.row()
                for cell in values:
                    value = " ".join(cell.split())  # many line breaks could make a row taller than the page
                    row.cell(value if len(value) <= PDF_CELL else f"{value[: PDF_CELL - 1]}…")

    text(title, 16, bold=True)
    pdf.ln(2)
    table(_head(report), heading=False, widths=(1, 3))
    text("Risk and remediation", 11, bold=True, space=5)
    pdf.ln(1)
    table(_figures(report.summary), heading=False, widths=(1, 3))
    text("Coverage and data age", 11, bold=True, space=5)
    pdf.ln(1)
    table(_figures(report.coverage_summary), heading=False, widths=(1, 3))
    text("Known limitations", 11, bold=True, space=5)
    pdf.ln(1)
    for limitation in _limitations(report):
        text(f"•  {limitation}")

    for section in _sections(report):
        rows = section["rows"]
        text(section["title"], 11, bold=True, space=7)
        text(f"{section['total']} records")
        pdf.ln(1)
        if rows:
            table([section["columns"], *rows[:PDF_ROWS]], heading=True)
        if len(rows) > PDF_ROWS:
            text(f"This PDF shows the first {PDF_ROWS} rows. The CSV file contains {len(rows)}.", space=1)
    return bytes(pdf.output())
