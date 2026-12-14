from __future__ import annotations

import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from sibaudit.checkstyle import format_checkstyle
from sibaudit.scanner import Finding


def _finding(code: str, severity: str, line: int, **kw) -> Finding:
    return Finding(
        file_path=kw.pop("path", Path("/proj/src/C.sol")),
        line_number=line,
        code=code,
        severity=severity,
        message=kw.pop("message", "msg"),
        line_text=kw.pop("text", "x();"),
        **kw,
    )


def _root(xml: str) -> ET.Element:
    root = ET.fromstring(xml)
    assert root.tag == "checkstyle"
    assert root.attrib["version"] == "4.3"
    return root


def test_clean_scan_is_an_empty_root() -> None:
    xml = format_checkstyle([])
    assert list(_root(xml)) == []
    assert xml.startswith('<?xml version="1.0" encoding="UTF-8"?>')
    assert xml.endswith("\n")


def test_findings_are_grouped_per_file() -> None:
    findings = [
        _finding("A001", "MEDIUM", 9, message="risky tx.origin"),
        _finding("A026", "HIGH", 3, path=Path("/proj/src/B.sol"), message="replay"),
        _finding("A017", "LOW", 2),
    ]
    root = _root(format_checkstyle(findings, cwd=Path("/proj")))
    files = list(root)
    assert [f.attrib["name"] for f in files] == ["src/B.sol", "src/C.sol"]
    b_errors = list(files[0])
    assert len(b_errors) == 1
    assert b_errors[0].attrib == {
        "line": "3",
        "severity": "error",
        "message": "replay",
        "source": "sibaudit.A026",
    }
    c_errors = list(files[1])
    assert [e.attrib["line"] for e in c_errors] == ["2", "9"]
    assert [e.attrib["severity"] for e in c_errors] == ["info", "warning"]


def test_severity_mapping() -> None:
    findings = [
        _finding("A100", "CRITICAL", 1),
        _finding("A101", "HIGH", 2),
        _finding("A102", "MEDIUM", 3),
        _finding("A103", "LOW", 4),
        _finding("A104", "WEIRD", 5),
    ]
    root = _root(format_checkstyle(findings, cwd=Path("/proj")))
    got = [e.attrib["severity"] for e in list(root)[0]]
    assert got == ["error", "error", "warning", "info", "warning"]


def test_same_line_is_ordered_by_rule_and_line_zero_is_clamped() -> None:
    findings = [
        _finding("A009", "LOW", 4),
        _finding("A002", "LOW", 4),
        _finding("A003", "LOW", 0),
    ]
    root = _root(format_checkstyle(findings, cwd=Path("/proj")))
    errors = list(list(root)[0])
    assert [(e.attrib["line"], e.attrib["source"]) for e in errors] == [
        ("1", "sibaudit.A003"),
        ("4", "sibaudit.A002"),
        ("4", "sibaudit.A009"),
    ]


def test_message_cannot_break_the_xml() -> None:
    finding = _finding(
        "A002",
        "MEDIUM",
        4,
        message='a <b> & "c" \'d\'\nnext\x07line',
    )
    xml = format_checkstyle([finding], cwd=Path("/proj"))
    error = list(list(_root(xml))[0])[0]
    assert error.attrib["message"] == 'a <b> & "c" \'d\'\nnext line'


def test_hint_is_added_to_the_message() -> None:
    finding = _finding("A001", "MEDIUM", 1, message="tx.origin", suggestion="use msg.sender")
    root = _root(format_checkstyle([finding], cwd=Path("/proj")))
    error = list(list(root)[0])[0]
    assert error.attrib["message"] == "tx.origin (hint: use msg.sender)"


def test_paths_outside_cwd_stay_absolute() -> None:
    finding = _finding("A001", "MEDIUM", 1, path=Path("/elsewhere/X.sol"))
    root = _root(format_checkstyle([finding], cwd=Path("/proj")))
    assert list(root)[0].attrib["name"] == "/elsewhere/X.sol"


def test_order_is_stable() -> None:
    findings = [
        _finding("A017", "LOW", 1, path=Path("/proj/b/Z.sol")),
        _finding("A001", "MEDIUM", 5),
        _finding("A003", "HIGH", 30),
        _finding("A004", "HIGH", 2, path=Path("/proj/a/A.sol")),
    ]
    first = format_checkstyle(findings, cwd=Path("/proj"))
    assert first == format_checkstyle(list(reversed(findings)), cwd=Path("/proj"))
    assert [f.attrib["name"] for f in _root(first)] == ["a/A.sol", "b/Z.sol", "src/C.sol"]


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "Vulnerable.sol"


def _run(*args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "sibaudit", "--format", "checkstyle", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )


def test_cli_checkstyle_on_sample() -> None:
    proc = _run(str(SAMPLE))
    assert proc.returncode == 1
    files = list(_root(proc.stdout))
    assert len(files) == 1
    assert files[0].attrib["name"] == "examples/Vulnerable.sol"
    sources = {e.attrib["source"] for e in files[0]}
    assert "sibaudit.A001" in sources
    assert "sibaudit.A050" in sources
    assert {e.attrib["severity"] for e in files[0]} <= {"error", "warning", "info"}


def test_cli_checkstyle_clean_file(tmp_path: Path) -> None:
    sol = tmp_path / "Ok.sol"
    sol.write_text("pragma solidity 0.8.24;\ncontract Ok {}\n")
    proc = _run(str(sol))
    assert proc.returncode == 0
    assert proc.stdout == format_checkstyle([])


def test_cli_checkstyle_respects_filters_and_output(tmp_path: Path) -> None:
    out = tmp_path / "sibaudit-checkstyle.xml"
    proc = _run("--only", "A001", "--output", str(out), str(SAMPLE))
    assert proc.returncode == 1
    assert proc.stdout == ""
    files = list(_root(out.read_text(encoding="utf-8")))
    assert {e.attrib["source"] for e in files[0]} == {"sibaudit.A001"}


def test_cli_checkstyle_repeat_runs_match() -> None:
    assert _run(str(SAMPLE)).stdout == _run(str(SAMPLE)).stdout
