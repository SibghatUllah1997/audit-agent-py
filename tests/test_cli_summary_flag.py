from __future__ import annotations

import json
from pathlib import Path

import pytest

from sibaudit.cli import main

RISKY = """
pragma solidity 0.8.20;
contract C {
    function f() external view returns (address) {
        return tx.origin;
    }
}
""".strip()


def _scan(argv: list[str], capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
    with pytest.raises(SystemExit) as done:
        main(argv)
    captured = capsys.readouterr()
    return int(done.value.code), captured.out, captured.err


@pytest.fixture
def risky(tmp_path: Path) -> Path:
    sol = tmp_path / "Token.sol"
    sol.write_text(RISKY)
    return sol


def test_json_stays_clean_and_table_goes_to_stderr(
    risky: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _scan([str(risky), "--format", "json", "--summary"], capsys)
    assert code == 1
    records = [json.loads(line) for line in out.splitlines()]
    assert [r["code"] for r in records] == ["A001"]
    assert err.startswith("1 finding")
    assert "by rule" in err and "by severity" in err


def test_without_flag_stderr_is_empty(risky: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, _, err = _scan([str(risky), "--format", "csv"], capsys)
    assert err == ""


def test_text_to_terminal_is_not_printed_twice(
    risky: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out, err = _scan([str(risky), "--summary"], capsys)
    assert "by severity" in out
    assert err == ""


def test_summary_format_is_not_printed_twice(
    risky: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out, err = _scan([str(risky), "--format", "summary", "--summary"], capsys)
    assert out.startswith("1 finding")
    assert err == ""


def test_text_to_a_file_still_shows_the_table(
    risky: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "report.txt"
    _, out, err = _scan([str(risky), "--summary", "--output", str(report)], capsys)
    assert out == ""
    assert "Token.sol:" in report.read_text(encoding="utf-8")
    assert err.startswith("1 finding")


def test_clean_scan_prints_zero_count(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sol = tmp_path / "Clean.sol"
    sol.write_text("pragma solidity 0.8.20;\ncontract C {}\n")
    code, out, err = _scan([str(sol), "--summary"], capsys)
    assert code == 0
    assert out == ""
    assert err.strip() == "0 findings"


def test_counts_follow_filters(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    sol = tmp_path / "Token.sol"
    sol.write_text(RISKY)
    _, _, err = _scan(
        [str(sol), "--format", "sarif", "--summary", "--min-severity", "high"], capsys
    )
    assert err.strip() == "0 findings"


@pytest.mark.parametrize("value", ["1", "true", "YES"])
def test_env_turns_it_on(
    risky: Path, value: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_SUMMARY", value)
    _, _, err = _scan([str(risky), "--format", "json"], capsys)
    assert err.startswith("1 finding")


@pytest.mark.parametrize("value", ["", "0", "no"])
def test_env_off_values(
    risky: Path, value: str, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_SUMMARY", value)
    _, _, err = _scan([str(risky), "--format", "json"], capsys)
    assert err == ""
