"""Checkstyle XML report for Jenkins and other XML-based CI tools."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from xml.sax.saxutils import escape

from .report import relative_display_path
from .scanner import Finding

# Most readers (Jenkins warnings-ng, reviewdog, Bitbucket) only know these
# three. CRITICAL and HIGH both fail a build, so they share "error".
_SEVERITY = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "info",
    "INFO": "info",
}

CHECKSTYLE_VERSION = "4.3"


def _attr(value: object) -> str:
    # Control chars other than tab/newline are not legal in XML 1.0, so a
    # stray one in a source line would make the whole report unreadable.
    cleaned = "".join(
        ch if ch in "\t\n" or ord(ch) >= 0x20 else " " for ch in str(value)
    )
    return escape(
        cleaned, {'"': "&quot;", "'": "&apos;", "\n": "&#10;", "\t": "&#9;"}
    )


def format_checkstyle(
    findings: Sequence[Finding], *, cwd: Path | None = None, preserve_order: bool = False
) -> str:
    """Render findings as a Checkstyle XML report.

    Findings are grouped into one ``<file>`` per path, files sorted by path and
    errors by line then rule, so the same scan always gives the same XML. A
    clean scan is an empty ``<checkstyle>`` root, which readers treat as zero
    issues.
    """
    root = (cwd or Path.cwd()).resolve()
    by_file: dict[str, list[Finding]] = {}
    for finding in findings:
        path = relative_display_path(Path(finding.file_path), root)
        by_file.setdefault(path, []).append(finding)

    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<checkstyle version="{CHECKSTYLE_VERSION}">',
    ]
    file_order = list(by_file) if preserve_order else sorted(by_file)
    for path in file_order:
        lines.append(f'  <file name="{_attr(path)}">')
        grouped = by_file[path]
        if not preserve_order:
            grouped = sorted(grouped, key=lambda f: (f.line_number, f.code))
        for finding in grouped:
            message = finding.message
            if finding.suggestion:
                message += f" (hint: {finding.suggestion})"
            severity = _SEVERITY.get(finding.severity, "warning")
            lines.append(
                f'    <error line="{max(finding.line_number, 1)}" '
                f'severity="{severity}" '
                f'message="{_attr(message)}" '
                f'source="sibaudit.{_attr(finding.code)}"/>'
            )
        lines.append("  </file>")
    lines += ["</checkstyle>", ""]
    return "\n".join(lines)
