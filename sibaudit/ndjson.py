"""NDJSON output: one self-contained JSON finding per line for log pipelines."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .baseline import normalize_line_text
from .report import relative_display_path
from .rules import confidence_of
from .scanner import Finding


def fingerprint(path: str, finding: Finding) -> str:
    """Hash of path, rule, and the flagged statement, without the line number.

    Leaving the line out keeps the id stable when code above the finding moves,
    so a log dashboard can group the same issue across runs.
    """
    payload = f"{path}\n{finding.code}\n{normalize_line_text(finding.line_text)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _record(path: str, finding: Finding) -> dict[str, object]:
    record: dict[str, object] = {
        "tool": "sibaudit",
        "version": __version__,
        "rule": finding.code,
        "severity": finding.severity,
        "confidence": confidence_of(finding.code),
        "path": path,
        "line": max(finding.line_number, 1),
        "message": finding.message,
        "code": finding.line_text.strip(),
        "fingerprint": fingerprint(path, finding),
    }
    if finding.suggestion:
        record["suggestion"] = finding.suggestion
    return record


def format_ndjson(
    findings: Sequence[Finding], *, cwd: Path | None = None, preserve_order: bool = False
) -> str:
    """Render findings as newline-delimited JSON.

    Every line has the same keys, so a shipper like Vector, Fluent Bit, or
    Filebeat can map them without a schema per run. Lines are sorted by path,
    line, and rule. A clean scan is an empty string.
    """
    root = (cwd or Path.cwd()).resolve()
    rows = []
    for finding in findings:
        path = relative_display_path(Path(finding.file_path), root)
        rows.append(_record(path, finding))
    if not preserve_order:
        rows.sort(key=lambda r: (r["path"], r["line"], r["rule"], r["fingerprint"]))
    return "".join(
        json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows
    )
