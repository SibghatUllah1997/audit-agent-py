from __future__ import annotations

import csv
import io
import subprocess
import sys
from pathlib import Path

from sibaudit.csvout import HEADER, format_csv
from sibaudit.scanner import Finding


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


def _rows(raw: str) -> list[list[str]]:
    return list(csv.reader(io.StringIO(raw)))


def test_clean_scan_is_only_the_header() -> None:
    raw = format_csv([])
    assert _rows(raw) == [list(HEADER)]
    assert raw.endswith("\n")


def test_row_has_relative_path_and_stripped_source() -> None:
    raw = format_csv(
        [_finding("A043", "HIGH", 4, text="    _mint(to, id);  ", message="unsafe mint")],
        cwd=Path("/proj"),
    )
    assert _rows(raw)[1] == ["HIGH", "A043", "src/C.sol", "4", "unsafe mint", "_mint(to, id);", ""]


def test_highest_severity_first_then_path_line_rule() -> None:
    findings = [
        _finding("A009", "LOW", 1),
        _finding("A002", "HIGH", 9, path=Path("/proj/src/B.sol")),
        _finding("A005", "MEDIUM", 3),
        _finding("A001", "HIGH", 9, path=Path("/proj/src/B.sol")),
        _finding("A003", "HIGH", 2),
    ]
    first = format_csv(findings, cwd=Path("/proj"))
    assert first == format_csv(list(reversed(findings)), cwd=Path("/proj"))
    assert [r[1] for r in _rows(first)[1:]] == ["A001", "A002", "A003", "A005", "A009"]


def test_commas_quotes_and_newlines_round_trip() -> None:
    message = 'uses "from", a caller-supplied address,\nsee docs'
    raw = format_csv([_finding("A044", "HIGH", 7, message=message)], cwd=Path("/proj"))
    assert _rows(raw)[1][4] == message


def test_formula_like_cells_are_escaped() -> None:
    raw = format_csv(
        [_finding("A047", "MEDIUM", 3, text="-amount;", message="=HYPERLINK(1)")],
        cwd=Path("/proj"),
    )
    row = _rows(raw)[1]
    assert row[4] == "'=HYPERLINK(1)"
    assert row[5] == "'-amount;"


def test_suggestion_column_and_line_floor() -> None:
    raw = format_csv(
        [_finding("A001", "LOW", 0, suggestion="use a fixed pragma")], cwd=Path("/proj")
    )
    row = _rows(raw)[1]
    assert row[3] == "1"
    assert row[6] == "use a fixed pragma"


def test_paths_outside_the_root_stay_absolute() -> None:
    raw = format_csv([_finding("A001", "LOW", 2, path=Path("/other/C.sol"))], cwd=Path("/proj"))
    assert _rows(raw)[1][2] == "/other/C.sol"


ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "Vulnerable.sol"


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "sibaudit", *args],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )


def test_cli_csv_on_sample() -> None:
    proc = _run("--format", "csv", str(SAMPLE))
    assert proc.returncode != 0
    rows = _rows(proc.stdout)
    assert rows[0] == list(HEADER)
    body = rows[1:]
    assert any(row[1] == "A047" for row in body)
    assert {row[2] for row in body} == {"examples/Vulnerable.sol"}
    assert all(len(row) == len(HEADER) for row in body)


def test_cli_csv_clean_file(tmp_path: Path) -> None:
    sol = tmp_path / "Clean.sol"
    sol.write_text("pragma solidity 0.8.20;\ncontract Clean {}\n")
    proc = _run("--format", "csv", str(sol))
    assert proc.returncode == 0
    assert proc.stdout == format_csv([])


def test_cli_csv_writes_to_output_file(tmp_path: Path) -> None:
    out = tmp_path / "findings.csv"
    proc = _run("--format", "csv", "--output", str(out), str(SAMPLE))
    assert proc.returncode != 0
    assert proc.stdout == ""
    assert len(_rows(out.read_text(encoding="utf-8"))) > 1


def test_cli_csv_respects_filters() -> None:
    only = _rows(_run("--format", "csv", "--only", "A044", str(SAMPLE)).stdout)[1:]
    assert only and {row[1] for row in only} == {"A044"}
    high = _rows(_run("--format", "csv", "--min-severity", "HIGH", str(SAMPLE)).stdout)[1:]
    assert high and {row[0] for row in high} == {"HIGH"}


def test_cli_csv_includes_catalog_hints_with_suggest() -> None:
    rows = _rows(_run("--format", "csv", "--suggest", "--only", "A047", str(SAMPLE)).stdout)
    assert rows[1][6]
