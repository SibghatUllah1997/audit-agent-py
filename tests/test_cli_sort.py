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


def _codes(capsys: pytest.CaptureFixture[str]) -> list[str]:
    return [
        json.loads(ln)["code"]
        for ln in capsys.readouterr().out.splitlines()
        if ln.strip()
    ]


def test_sort_rule_orders_json_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit) as shown:
        main([str(sol), "--format", "json", "--sort", "rule", *ONLY])
    assert shown.value.code == 1
    assert _codes(capsys) == ["A001", "A002", "A004"]


def test_sort_severity_puts_high_first(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "json", "--sort", "severity", *ONLY])
    codes = _codes(capsys)
    assert codes[0] == "A004"
    assert set(codes) == {"A001", "A002", "A004"}


def test_sort_env_is_used_when_flag_omitted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_SORT", "rule")
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "json", *ONLY])
    assert _codes(capsys) == ["A001", "A002", "A004"]


def test_sort_flag_wins_over_env(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_SORT", "rule")
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "json", "--sort", "severity", *ONLY])
    assert _codes(capsys)[0] == "A004"


def test_unknown_sort_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit) as shown:
        main([str(sol), "--format", "json", "--sort", "line"])
    assert shown.value.code == 2
    err = capsys.readouterr().err
    assert "unknown sort" in err
    assert "severity" in err


def test_csv_follows_sort_rule(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "csv", "--sort", "rule", *ONLY])
    rows = [ln.split(",")[1] for ln in capsys.readouterr().out.splitlines()[1:] if ln]
    assert rows == ["A001", "A002", "A004"]
