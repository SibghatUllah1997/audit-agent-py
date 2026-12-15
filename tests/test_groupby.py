from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.groupby import GroupByError, format_grouped_text, parse_group_by
from sibaudit.scanner import Finding


def _finding(code: str, severity: str, line: int, path: str, hint: str | None = None) -> Finding:
    return Finding(
        file_path=Path(path),
        line_number=line,
        code=code,
        severity=severity,
        message="msg",
        line_text="x();",
        suggestion=hint,
    )


def _sample() -> list[Finding]:
    return [
        _finding("A009", "LOW", 4, "/proj/src/B.sol"),
        _finding("A002", "HIGH", 9, "/proj/src/A.sol"),
        _finding("A001", "HIGH", 3, "/proj/src/B.sol"),
        _finding("A002", "HIGH", 2, "/proj/src/B.sol"),
    ]


def test_parse_group_by_accepts_blank_and_canonicalizes() -> None:
    assert parse_group_by(None) is None
    assert parse_group_by("  ") is None
    assert parse_group_by("Rule") == "rule"
    assert parse_group_by("FILE") == "file"


def test_parse_group_by_rejects_unknown_keys() -> None:
    with pytest.raises(GroupByError, match="severity"):
        parse_group_by("severity")


def test_group_by_rule_prints_a_heading_per_code() -> None:
    text = format_grouped_text(_sample(), "rule")
    assert text.startswith("A001 (1)\n")
    assert "\n\nA002 (2)\n" in text
    assert text.index("A001 (1)") < text.index("A002 (2)") < text.index("A009 (1)")
    # Arrival order inside a group is kept (A.sol line 9 before B.sol line 2).
    a002 = text.split("A002 (2)\n", 1)[1].split("\n\n", 1)[0]
    lines = a002.splitlines()
    assert lines[0].endswith("A.sol:9: A002 msg")
    assert lines[1].endswith("B.sol:2: A002 msg")


def test_group_by_file_prints_a_heading_per_path() -> None:
    text = format_grouped_text(_sample(), "file")
    assert "/proj/src/A.sol (1)" in text
    assert "/proj/src/B.sol (3)" in text
    assert text.index("/proj/src/A.sol (1)") < text.index("/proj/src/B.sol (3)")


def test_grouped_text_includes_hints() -> None:
    findings = [_finding("A001", "HIGH", 1, "C.sol", hint="use msg.sender")]
    text = format_grouped_text(findings, "rule")
    assert "    hint: use msg.sender" in text


def test_unknown_mode_raises() -> None:
    with pytest.raises(GroupByError, match="line"):
        format_grouped_text([], "line")
