"""SonarQube generic issue import JSON for external analyzer dashboards."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

from .report import relative_display_path
from .scanner import Finding

ENGINE_ID = "sibaudit"

# SonarQube accepts BLOCKER, CRITICAL, MAJOR, MINOR, and INFO.
_SEVERITY = {
    "CRITICAL": "BLOCKER",
    "HIGH": "CRITICAL",
    "MEDIUM": "MAJOR",
    "LOW": "MINOR",
    "INFO": "INFO",
}

# Anything that can be exploited is a vulnerability; style-level hints are smells.
_TYPE = {
    "CRITICAL": "VULNERABILITY",
    "HIGH": "VULNERABILITY",
    "MEDIUM": "VULNERABILITY",
    "LOW": "CODE_SMELL",
    "INFO": "CODE_SMELL",
}


def format_sonarqube(
    findings: Sequence[Finding], *, cwd: Path | None = None, preserve_order: bool = False
) -> str:
    """Render findings as a SonarQube generic issue import report.

    A clean scan is an empty `issues` array. Issues are sorted by path, line,
    and rule so the same findings always produce the same JSON.
    """
    root = (cwd or Path.cwd()).resolve()
    issues = []
    for finding in findings:
        path = relative_display_path(Path(finding.file_path), root)
        issues.append(
            {
                "engineId": ENGINE_ID,
                "ruleId": finding.code,
                "severity": _SEVERITY.get(finding.severity, "MAJOR"),
                "type": _TYPE.get(finding.severity, "VULNERABILITY"),
                "primaryLocation": {
                    "message": finding.message,
                    "filePath": path,
                    "textRange": {"startLine": max(finding.line_number, 1)},
                },
            }
        )
    if not preserve_order:
        issues.sort(
            key=lambda i: (
                i["primaryLocation"]["filePath"],
                i["primaryLocation"]["textRange"]["startLine"],
                i["ruleId"],
            )
        )
    return json.dumps({"issues": issues}, indent=2, ensure_ascii=False) + "\n"
