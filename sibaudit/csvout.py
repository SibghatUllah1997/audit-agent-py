"""CSV output for triaging findings in a spreadsheet."""

from __future__ import annotations

import csv
import io
from collections.abc import Sequence
from pathlib import Path

from .config import SEVERITY_RANK
from .report import relative_display_path
from .scanner import Finding

HEADER = ("severity", "rule", "path", "line", "message", "code", "suggestion")

# Spreadsheets treat a cell that starts with one of these as a formula. A source
# line like `-amount;` or a crafted string literal could otherwise run as one.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _cell(value: str) -> str:
    if value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def format_csv(
    findings: Sequence[Finding], *, cwd: Path | None = None, preserve_order: bool = False
) -> str:
    """Render findings as CSV with a header row.

    Rows are sorted highest severity first, then by path, line, and rule, so
    the same scan always gives the same file. A clean scan is just the header.
    """
    root = (cwd or Path.cwd()).resolve()
    rows = []
    for finding in findings:
        rows.append(
            (
                -SEVERITY_RANK.get(finding.severity, 0),
                relative_display_path(Path(finding.file_path), root),
                max(finding.line_number, 1),
                finding.code,
                finding,
            )
        )
    if not preserve_order:
        rows.sort(key=lambda r: r[:4])

    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(HEADER)
    for _, path, line, code, finding in rows:
        writer.writerow(
            (
                finding.severity,
                code,
                _cell(path),
                line,
                _cell(finding.message),
                _cell(finding.line_text.strip()),
                _cell(finding.suggestion or ""),
            )
        )
    return buf.getvalue()
