"""Group text findings for ``--group-by`` / ``SIBAUDIT_GROUP_BY``."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from pathlib import Path

from .scanner import Finding

GROUP_BY_MODES = ("rule", "file")


class GroupByError(ValueError):
    """Raised when ``--group-by`` / ``SIBAUDIT_GROUP_BY`` is not a known key."""


def parse_group_by(value: str | None) -> str | None:
    """Return a canonical group-by key, or ``None`` when ``value`` is blank."""
    if value is None:
        return None
    text = value.strip().lower()
    if not text:
        return None
    if text not in GROUP_BY_MODES:
        raise GroupByError(f"unknown group-by {value!r}; use rule or file")
    return text


def _finding_line(finding: Finding) -> str:
    rel = str(Path(finding.file_path))
    line = f"{rel}:{finding.line_number}: {finding.code} {finding.message}"
    if finding.suggestion:
        return f"{line}\n    hint: {finding.suggestion}"
    return line


def format_grouped_text(findings: Sequence[Finding], mode: str) -> str:
    """Text report with one heading per rule or file.

    Group order is the rule code or the file path. Findings inside a group keep
    the order they arrived in (scan order, or ``--sort`` if that ran first).
    """
    if mode not in GROUP_BY_MODES:
        raise GroupByError(f"unknown group-by {mode!r}; use rule or file")
    buckets: dict[str, list[Finding]] = defaultdict(list)
    for finding in findings:
        key = finding.code if mode == "rule" else str(finding.file_path)
        buckets[key].append(finding)
    chunks: list[str] = []
    for key in sorted(buckets):
        items = buckets[key]
        heading = f"{key} ({len(items)})"
        body = "\n".join(_finding_line(item) for item in items)
        chunks.append(f"{heading}\n{body}")
    return "\n\n".join(chunks)
