from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from sibaudit.gitlab import format_gitlab
from sibaudit.scanner import Finding

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "Vulnerable.sol"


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


def test_clean_scan_is_empty_array() -> None:
    raw = format_gitlab([])
    assert raw == "[]\n"
    assert json.loads(raw) == []


def test_findings_use_stable_fingerprints_and_gitlab_severity() -> None:
    findings = [
        _finding("A043", "HIGH", 4, message="unsafe mint"),
        _finding("A001", "LOW", 2, message="tx.origin"),
    ]
    first = format_gitlab(findings, cwd=Path("/proj"))
    second = format_gitlab(list(reversed(findings)), cwd=Path("/proj"))
    assert first == second
    rows = json.loads(first)
    assert [r["check_name"] for r in rows] == ["A001", "A043"]
    assert rows[0]["severity"] == "minor"
    assert rows[1]["severity"] == "major"
    assert rows[1]["location"] == {"path": "src/C.sol", "lines": {"begin": 4}}
    assert rows[1]["description"].startswith("A043 ")
    assert len(rows[1]["fingerprint"]) == 64
    assert first.endswith("\n")


def test_cli_gitlab_on_sample() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "sibaudit", "--format", "gitlab", str(SAMPLE)],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert proc.returncode != 0
    rows = json.loads(proc.stdout)
    assert any(row["check_name"] == "A043" for row in rows)
    assert all("fingerprint" in row and "location" in row for row in rows)


def test_cli_gitlab_clean_file(tmp_path: Path) -> None:
    sol = tmp_path / "Clean.sol"
    sol.write_text("pragma solidity 0.8.20;\ncontract Clean {}\n")
    proc = subprocess.run(
        [sys.executable, "-m", "sibaudit", "--format", "gitlab", str(sol)],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert proc.returncode == 0
    assert proc.stdout == format_gitlab([])
