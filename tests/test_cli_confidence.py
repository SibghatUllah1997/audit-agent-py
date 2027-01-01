from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from sibaudit.rules import RULES

REPO = Path(__file__).resolve().parents[1]
STYLE = {"A006", "A017", "A023"}
CODE = """pragma solidity ^0.8.20;
contract C {
    uint256 public until;
    function open() external { until = block.timestamp + 604800; }
}
"""


def scan(tmp_path: Path, *args: str, env: dict[str, str] | None = None, config: str = ""):
    (tmp_path / "C.sol").write_text(CODE)
    (tmp_path / "sibaudit.toml").write_text(config)
    return subprocess.run(
        [sys.executable, "-m", "sibaudit", "--format", "json", *args, "C.sol"],
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(REPO), **(env or {})},
        capture_output=True,
        text=True,
        check=False,
    )


def codes(proc: subprocess.CompletedProcess[str]) -> set[str]:
    return {json.loads(line)["code"] for line in proc.stdout.splitlines()}


def test_style_rules_are_hidden_and_do_not_fail_the_run(tmp_path: Path) -> None:
    proc = scan(tmp_path)
    assert codes(proc) == set()
    assert proc.returncode == 0
    assert "note: 3 findings below MEDIUM confidence hidden" in proc.stderr


def test_quiet_drops_the_note(tmp_path: Path) -> None:
    assert scan(tmp_path, "--quiet").stderr == ""


@pytest.mark.parametrize("how", ["flag", "env"])
def test_low_shows_everything(tmp_path: Path, how: str) -> None:
    if how == "flag":
        proc = scan(tmp_path, "--min-confidence", "low")
    else:
        proc = scan(tmp_path, env={"SIBAUDIT_MIN_CONFIDENCE": "LOW"})
    assert codes(proc) == STYLE
    assert proc.returncode == 1
    assert "hidden" not in proc.stderr
    assert {json.loads(line)["confidence"] for line in proc.stdout.splitlines()} == {"LOW"}


def test_naming_a_rule_shows_it(tmp_path: Path) -> None:
    assert codes(scan(tmp_path, "--only", "A017")) == {"A017"}
    assert codes(scan(tmp_path, config='[rules]\nA006 = "HIGH"\nA023 = true\n')) == {
        "A006",
        "A023",
    }
    assert codes(scan(tmp_path, config="[rules]\nA017 = false\n")) == set()


def test_high_keeps_only_the_surest_rules(tmp_path: Path) -> None:
    (tmp_path / "D.sol").write_text(
        "contract D {\n"
        "    function a(address payable to) external { to.send(1); }\n"
        "    function b(address payable to) external { selfdestruct(to); }\n"
        "}\n"
    )
    proc = scan(tmp_path, "--min-confidence", "HIGH", "D.sol")
    assert codes(proc) == {"A002"}


def test_unknown_level_is_an_error(tmp_path: Path) -> None:
    proc = scan(tmp_path, "--min-confidence", "sure")
    assert proc.returncode == 2
    assert "unknown confidence 'sure'" in proc.stderr


def test_every_rule_has_a_confidence() -> None:
    assert {rule.confidence for rule in RULES} == {"HIGH", "MEDIUM", "LOW"}
    assert {rule.code for rule in RULES if rule.confidence == "LOW"} == STYLE


def test_sarif_has_precision(tmp_path: Path) -> None:
    proc = scan(tmp_path, "--min-confidence", "LOW", "--format", "sarif")
    rules = json.loads(proc.stdout)["runs"][0]["tool"]["driver"]["rules"]
    assert {rule["properties"]["precision"] for rule in rules} == {"low"}
