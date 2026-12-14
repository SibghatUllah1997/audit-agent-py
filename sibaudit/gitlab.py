"""GitLab Code Quality JSON report for merge request widgets."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from pathlib import Path

from .report import relative_display_path
from .scanner import Finding

# GitLab accepts info, minor, major, critical, and blocker.
_SEVERITY = {
    "CRITICAL": "critical",
    "HIGH": "major",
    "MEDIUM": "major",
    "LOW": "minor",
    "INFO": "info",
}


def _fingerprint(path: str, finding: Finding) -> str:
    payload = f"{path}:{finding.line_number}:{finding.code}:{finding.message}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def format_gitlab(
    findings: Sequence[Finding], *, cwd: Path | None = None, preserve_order: bool = False
) -> str:
    """Render findings as GitLab Code Quality JSON.

    An empty scan is an empty array. The same findings always produce the
    same JSON, including fingerprints, so a later pipeline can diff them.
    """
    root = (cwd or Path.cwd()).resolve()
    rows = []
    for finding in findings:
        path = relative_display_path(Path(finding.file_path), root)
        rows.append(
            {
                "description": f"{finding.code} {finding.message}",
                "check_name": finding.code,
                "fingerprint": _fingerprint(path, finding),
                "severity": _SEVERITY.get(finding.severity, "major"),
                "location": {
                    "path": path,
                    "lines": {"begin": finding.line_number},
                },
            }
        )
    if not preserve_order:
        rows.sort(
            key=lambda r: (
                r["location"]["path"],
                r["location"]["lines"]["begin"],
                r["check_name"],
            )
        )
    return json.dumps(rows, indent=2, ensure_ascii=False) + "\n"
