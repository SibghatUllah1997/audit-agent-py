from __future__ import annotations

import json
from pathlib import Path

import pytest

from sibaudit.cli import main

RISKY = """
pragma solidity 0.8.20;
contract C {
    function f(address t) external returns (address) {
        t.call("");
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
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    (tmp_path / "Token.sol").write_text(RISKY)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def test_each_line_is_a_finding_with_relative_path(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, out, err = _scan(["Token.sol", "--format", "ndjson"], capsys)
    assert code == 1
    assert err == ""
    records = [json.loads(line) for line in out.splitlines()]
    assert {r["rule"] for r in records} >= {"A001", "A002"}
    assert all(r["path"] == "Token.sol" and r["tool"] == "sibaudit" for r in records)
    assert [r["line"] for r in records] == sorted(r["line"] for r in records)


def test_clean_scan_is_empty_and_exits_zero(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    (tmp_path / "Ok.sol").write_text("pragma solidity 0.8.20;\ncontract Ok {}\n")
    monkeypatch.chdir(tmp_path)
    code, out, _ = _scan(["Ok.sol", "--format", "ndjson"], capsys)
    assert code == 0
    assert out == ""


def test_output_file_filters_and_summary_on_stderr(
    project: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = project / "findings.ndjson"
    argv = ["Token.sol", "--format", "ndjson", "--only", "A001", "--summary"]
    _, out, err = _scan(argv + ["--output", str(target)], capsys)
    assert out == ""
    assert err.startswith("1 finding")
    (record,) = [json.loads(line) for line in target.read_text().splitlines()]
    assert record["rule"] == "A001"


def test_suggest_adds_hint_field(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, out, _ = _scan(["Token.sol", "--format", "ndjson", "--only", "A001", "--suggest"], capsys)
    (record,) = [json.loads(line) for line in out.splitlines()]
    assert record["suggestion"]
