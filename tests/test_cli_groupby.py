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


def test_group_by_rule_prints_headings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit) as shown:
        main([str(sol), "--group-by", "rule", *ONLY])
    assert shown.value.code == 1
    out = capsys.readouterr().out
    assert "A001 (1)" in out
    assert "A002 (1)" in out
    assert "A004 (1)" in out
    assert out.index("A001 (1)") < out.index("A002 (1)") < out.index("A004 (1)")
    assert f"{sol}:4: A001" in out
    assert "by rule" in out


def test_group_by_file_prints_path_heading(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    other = tmp_path / "Other.sol"
    other.write_text(SOURCE)
    with pytest.raises(SystemExit):
        main([str(sol), str(other), "--group-by", "file", *ONLY])
    out = capsys.readouterr().out
    assert f"{other} (3)" in out
    assert f"{sol} (3)" in out
    assert out.index(f"{other} (3)") < out.index(f"{sol} (3)")


def test_group_by_env_is_used_when_flag_omitted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_GROUP_BY", "rule")
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), *ONLY])
    assert "A001 (1)" in capsys.readouterr().out


def test_group_by_flag_wins_over_env(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIBAUDIT_GROUP_BY", "rule")
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--group-by", "file", *ONLY])
    out = capsys.readouterr().out
    assert f"{sol} (3)" in out
    assert "A001 (1)" not in out


def test_unknown_group_by_exits_2(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit) as shown:
        main([str(sol), "--group-by", "severity"])
    assert shown.value.code == 2
    err = capsys.readouterr().err
    assert "unknown group-by" in err
    assert "rule" in err


def test_json_ignores_group_by(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sol = _sol(tmp_path)
    with pytest.raises(SystemExit):
        main([str(sol), "--format", "json", "--group-by", "rule", *ONLY])
    out = capsys.readouterr().out
    assert "A001 (1)" not in out
    records = [json.loads(ln) for ln in out.splitlines() if ln.strip()]
    assert {r["code"] for r in records} == {"A001", "A002", "A004"}
