from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.csvout import format_csv
from sibaudit.scanner import Finding
from sibaudit.sort import SortError, parse_sort, sort_findings


def _finding(code: str, severity: str, line: int, path: str) -> Finding:
    return Finding(
        file_path=Path(path),
        line_number=line,
        code=code,
        severity=severity,
        message="msg",
        line_text="x();",
    )


def _sample() -> list[Finding]:
    return [
        _finding("A009", "LOW", 4, "/proj/src/B.sol"),
        _finding("A002", "HIGH", 9, "/proj/src/A.sol"),
        _finding("A001", "HIGH", 3, "/proj/src/B.sol"),
        _finding("A005", "MEDIUM", 1, "/proj/src/A.sol"),
    ]


def test_parse_sort_accepts_blank_and_canonicalizes() -> None:
    assert parse_sort(None) is None
    assert parse_sort("  ") is None
    assert parse_sort("Severity") == "severity"
    assert parse_sort("PATH") == "path"
    assert parse_sort("rule") == "rule"


def test_parse_sort_rejects_unknown_keys() -> None:
    with pytest.raises(SortError, match="line"):
        parse_sort("line")


def test_sort_by_severity_then_path_line_rule() -> None:
    codes = [f.code for f in sort_findings(_sample(), "severity")]
    assert codes == ["A002", "A001", "A005", "A009"]


def test_sort_by_path_then_line_rule() -> None:
    codes = [f.code for f in sort_findings(_sample(), "path")]
    assert codes == ["A005", "A002", "A001", "A009"]


def test_sort_by_rule_then_path_line() -> None:
    codes = [f.code for f in sort_findings(_sample(), "rule")]
    assert codes == ["A001", "A002", "A005", "A009"]


def test_csv_preserve_order_keeps_the_given_sequence() -> None:
    findings = _sample()
    raw = format_csv(findings, cwd=Path("/proj"), preserve_order=True)
    rows = [line.split(",")[1] for line in raw.strip().splitlines()[1:]]
    assert rows == [f.code for f in findings]
