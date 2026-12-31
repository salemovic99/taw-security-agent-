"""CSV that spreadsheet programs can open safely."""

import csv
import io
from collections.abc import Iterable, Sequence
from typing import Any


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    # Spreadsheet programs would run such a value as a formula.
    return f"'{text}" if text.startswith(("=", "+", "-", "@", "\t", "\r")) else text


def csv_text(rows: Iterable[Sequence[Any]]) -> str:
    buffer = io.StringIO()
    csv.writer(buffer).writerows([_cell(value) for value in row] for row in rows)
    return "\ufeff" + buffer.getvalue()  # the mark makes Excel read UTF-8
