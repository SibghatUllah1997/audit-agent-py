from __future__ import annotations

import json
from pathlib import Path

import pytest

from sibaudit.cli import main
from sibaudit.limits import MaxFindingsError, cap_findings, format_cap_note, parse_max_findings
from sibaudit.scanner import Finding

SOURCE = """
pragma solidity 0.8.20;
contract C {
    function f(address target) external {
        address who = tx.origin;
        target.call("");
        selfdestruct(payable(target));
    }
}
""".strip()
ONLY = ["--only", "A001,A002,A004"]


def _sol(tmp_path: Path) -> Path:
    sol = tmp_path / "Token.sol"
    sol.write_text(SOURCE)
    return sol


def _json_codes(out: str) -> list[str]:
    return [json.loads(ln)["code"] for ln in out.splitlines() if ln.strip()]


def _finding(code: str, n: int) -> Finding:
    return Finding(
        file_path=Path("C.sol"),
        line_number=n,
        code=code,
        severity="MEDIUM",
        message="m",
        line_text="x",
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(None, None), ("", None), ("  ", None), ("1", 1), ("20", 20), (" 3 ", 3)],
)
def test_parse_max_findings_accepts_blank_or_positive(
    raw: str | None, expected: int | None
) -> None:
    assert parse_max_findings(raw) == expected


@pytest.mark.parametrize("raw", ["0", "-1", "1.5", "all", "x"])
def test_parse_max_findings_rejects_invalid(raw: str) -> None:
    with pytest.raises(MaxFindingsError, match="--max-findings"):
        parse_max_findings(raw)


def test_cap_findings_keeps_order_and_unlimited() -> None:
    items = [_finding("A001", 1), _finding("A002", 2), _finding("A004", 3)]
    assert cap_findings(items, None) == items
    assert cap_findings(items, 10) == items
    assert cap_findings(items, 1) == items[:1]
    assert cap_findings(items, 2) == items[:2]


def test_format_cap_note_names_the_flag() -> None:
    assert format_cap_note(20, 87) == "note: showing 20 of 87 findings (--max-findings 20)"


def test_max_findings_limits_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit) as shown:
        main([str(sol), "--format", "json", "--max-findings", "2", *ONLY])
    assert shown.value.code == 1
    captured = capsys.readouterr()
    assert _json_codes(captured.out) == ["A001", "A002"]
    assert "showing 2 of 3 findings" in captured.err
    assert "--max-findings 2" in captured.err


def test_max_findings_follows_sort(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main(
            [
                str(sol),
                "--format",
                "json",
                "--sort",
                "severity",
                "--max-findings",
                "1",
                *ONLY,
            ]
        )
    assert _json_codes(capsys.readouterr().out) == ["A004"]


def test_text_footer_still_counts_every_finding(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--max-findings", "1", *ONLY])
    captured = capsys.readouterr()
    assert captured.out.count(": A00") == 1
    assert "3 findings" in captured.out
    assert "showing 1 of 3 findings" in captured.err


def test_summary_format_is_not_capped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "summary", "--max-findings", "1", *ONLY])
    captured = capsys.readouterr()
    assert captured.out.startswith("3 findings")
    assert "showing" not in captured.err


def test_stderr_summary_uses_full_counts(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "json", "--summary", "--max-findings", "1", *ONLY])
    captured = capsys.readouterr()
    assert _json_codes(captured.out) == ["A001"]
    assert "3 findings" in captured.err
    assert "showing 1 of 3 findings" in captured.err


def test_html_report_is_not_capped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    report = tmp_path / "report.html"
    with pytest.raises(SystemExit) as shown:
        main(
            [
                str(sol),
                "--format",
                "json",
                "--max-findings",
                "1",
                "--html-report",
                str(report),
                *ONLY,
            ]
        )
    assert shown.value.code == 1
    capsys.readouterr()
    page = report.read_text(encoding="utf-8")
    assert 'id="total">3 findings<' in page
    assert "A001" in page and "A002" in page and "A004" in page


def test_output_file_is_capped(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    report = tmp_path / "out.json"
    with pytest.raises(SystemExit):
        main(
            [
                str(sol),
                "--format",
                "json",
                "--max-findings",
                "1",
                "--output",
                str(report),
                *ONLY,
            ]
        )
    capsys.readouterr()
    assert _json_codes(report.read_text(encoding="utf-8")) == ["A001"]


def test_env_is_used_when_flag_omitted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_MAX_FINDINGS", "1")
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "json", *ONLY])
    assert _json_codes(capsys.readouterr().out) == ["A001"]


def test_flag_wins_over_env(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_MAX_FINDINGS", "1")
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "json", "--max-findings", "2", *ONLY])
    assert _json_codes(capsys.readouterr().out) == ["A001", "A002"]


def test_no_note_when_under_the_cap(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "json", "--max-findings", "10", *ONLY])
    captured = capsys.readouterr()
    assert len(_json_codes(captured.out)) == 3
    assert "showing" not in captured.err


def test_invalid_max_findings_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit) as shown:
        main([str(sol), "--format", "json", "--max-findings", "0"])
    assert shown.value.code == 2
    err = capsys.readouterr().err
    assert "at least 1" in err


def test_unknown_max_findings_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit) as shown:
        main([str(sol), "--max-findings", "all"])
    assert shown.value.code == 2
    assert "whole number" in capsys.readouterr().err
