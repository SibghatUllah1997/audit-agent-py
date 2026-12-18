from __future__ import annotations

import json
from pathlib import Path

import pytest

from sibaudit.cli import main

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


def _scan(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    with pytest.raises(SystemExit) as done:
        main(argv)
    captured = capsys.readouterr()
    return int(done.value.code), captured.out, captured.err


def test_quiet_drops_the_text_footer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    code, out, err = _scan([str(sol), "--quiet", *ONLY], capsys)
    assert code == 1
    assert f"{sol}:4: A001" in out
    assert f"{sol}:5: A002" in out
    assert f"{sol}:6: A004" in out
    assert "by rule" not in out
    assert "by severity" not in out
    assert "3 findings" not in out
    assert err == ""


def test_without_quiet_the_footer_is_still_there(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    _, out, _ = _scan([str(sol), *ONLY], capsys)
    assert "by rule" in out
    assert "3 findings" in out


def test_json_is_unchanged(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sol = _sol(tmp_path)
    with_quiet = _scan([str(sol), "--format", "json", "--quiet", *ONLY], capsys)
    without = _scan([str(sol), "--format", "json", *ONLY], capsys)
    assert with_quiet[0] == without[0] == 1
    assert with_quiet[1] == without[1]
    assert [json.loads(ln)["code"] for ln in with_quiet[1].splitlines() if ln.strip()] == [
        "A001",
        "A002",
        "A004",
    ]
    assert with_quiet[2] == without[2] == ""


def test_summary_format_still_prints_the_table(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    code, out, err = _scan([str(sol), "--format", "summary", "--quiet", *ONLY], capsys)
    assert code == 1
    assert out.startswith("3 findings")
    assert "by rule" in out
    assert err == ""


def test_quiet_with_summary_sends_counts_to_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    code, out, err = _scan([str(sol), "--quiet", "--summary", *ONLY], capsys)
    assert code == 1
    assert f"{sol}:4: A001" in out
    assert "by rule" not in out
    assert "3 findings" not in out
    assert err.startswith("3 findings")
    assert "by severity" in err


def test_group_by_keeps_headings_without_footer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    _, out, err = _scan([str(sol), "--quiet", "--group-by", "rule", *ONLY], capsys)
    assert "A001 (1)" in out
    assert f"{sol}:4: A001" in out
    assert "by rule" not in out
    assert "by severity" not in out
    assert err == ""


def test_output_file_has_no_footer(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    report = tmp_path / "out.txt"
    code, out, err = _scan(
        [str(sol), "--quiet", "--output", str(report), *ONLY], capsys
    )
    assert code == 1
    assert out == ""
    text = report.read_text(encoding="utf-8")
    assert f"{sol}:4: A001" in text
    assert "by rule" not in text
    assert "3 findings" not in text
    assert err == ""


def test_env_turns_it_on(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_QUIET", "1")
    sol = _sol(tmp_path)
    _, out, _ = _scan([str(sol), *ONLY], capsys)
    assert "by rule" not in out
    assert f"{sol}:4: A001" in out


@pytest.mark.parametrize("value", ["true", "YES"])
def test_env_on_values(
    tmp_path: Path,
    value: str,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SIBAUDIT_QUIET", value)
    sol = _sol(tmp_path)
    _, out, _ = _scan([str(sol), *ONLY], capsys)
    assert "by severity" not in out


@pytest.mark.parametrize("value", ["", "0", "no"])
def test_env_off_values(
    tmp_path: Path,
    value: str,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("SIBAUDIT_QUIET", value)
    sol = _sol(tmp_path)
    _, out, _ = _scan([str(sol), *ONLY], capsys)
    assert "by rule" in out


def test_flag_wins_over_env_off(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_QUIET", "0")
    sol = _sol(tmp_path)
    _, out, _ = _scan([str(sol), "--quiet", *ONLY], capsys)
    assert "by rule" not in out


def test_clean_scan_stays_silent(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sol = tmp_path / "Clean.sol"
    sol.write_text("pragma solidity 0.8.20;\ncontract C {}\n")
    code, out, err = _scan([str(sol), "--quiet"], capsys)
    assert code == 0
    assert out == ""
    assert err == ""


def test_max_findings_still_notes_on_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    code, out, err = _scan([str(sol), "--quiet", "--max-findings", "1", *ONLY], capsys)
    assert code == 1
    assert out.count(": A00") == 1
    assert "3 findings" not in out
    assert "showing 1 of 3 findings" in err
