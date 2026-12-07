from __future__ import annotations

import json
from pathlib import Path

from sibaudit.scanner import Finding
from sibaudit.sonarqube import format_sonarqube


def _finding(code: str, severity: str, line: int, text: str = "x();", **kw) -> Finding:
    return Finding(
        file_path=kw.pop("path", Path("/proj/src/C.sol")),
        line_number=line,
        code=code,
        severity=severity,
        message=kw.pop("message", "msg"),
        line_text=text,
        **kw,
    )


def test_clean_scan_is_an_empty_issue_list() -> None:
    raw = format_sonarqube([])
    assert json.loads(raw) == {"issues": []}
    assert raw.endswith("\n")


def test_issue_has_engine_rule_location_and_sonar_severity() -> None:
    raw = format_sonarqube(
        [_finding("A043", "HIGH", 4, message="unsafe mint")], cwd=Path("/proj")
    )
    (issue,) = json.loads(raw)["issues"]
    assert issue == {
        "engineId": "sibaudit",
        "ruleId": "A043",
        "severity": "CRITICAL",
        "type": "VULNERABILITY",
        "primaryLocation": {
            "message": "unsafe mint",
            "filePath": "src/C.sol",
            "textRange": {"startLine": 4},
        },
    }


def test_severity_and_type_mapping() -> None:
    findings = [
        _finding("A001", "HIGH", 1),
        _finding("A002", "MEDIUM", 2),
        _finding("A003", "LOW", 3),
    ]
    issues = json.loads(format_sonarqube(findings, cwd=Path("/proj")))["issues"]
    assert [(i["severity"], i["type"]) for i in issues] == [
        ("CRITICAL", "VULNERABILITY"),
        ("MAJOR", "VULNERABILITY"),
        ("MINOR", "CODE_SMELL"),
    ]


def test_output_is_sorted_and_independent_of_input_order() -> None:
    findings = [
        _finding("A009", "LOW", 9, path=Path("/proj/src/B.sol")),
        _finding("A002", "LOW", 3),
        _finding("A001", "LOW", 3),
        _finding("A005", "LOW", 1),
    ]
    first = format_sonarqube(findings, cwd=Path("/proj"))
    second = format_sonarqube(list(reversed(findings)), cwd=Path("/proj"))
    assert first == second
    ids = [i["ruleId"] for i in json.loads(first)["issues"]]
    assert ids == ["A009", "A005", "A001", "A002"]


def test_line_numbers_below_one_are_raised_to_one() -> None:
    issues = json.loads(format_sonarqube([_finding("A001", "LOW", 0)], cwd=Path("/proj")))
    assert issues["issues"][0]["primaryLocation"]["textRange"]["startLine"] == 1


def test_paths_outside_the_root_stay_absolute() -> None:
    outside = _finding("A001", "LOW", 2, path=Path("/other/C.sol"))
    raw = format_sonarqube([outside], cwd=Path("/proj"))
    assert json.loads(raw)["issues"][0]["primaryLocation"]["filePath"] == "/other/C.sol"
