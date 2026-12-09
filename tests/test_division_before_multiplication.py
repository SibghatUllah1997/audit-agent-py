from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, body: str) -> list:
    source = f"pragma solidity 0.8.20;\ncontract C {{\n{body}\n}}\n"
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A048"]


def test_flags_divide_then_multiply(tmp_path: Path) -> None:
    body = """
    function quote(uint256 amount, uint256 price, uint256 scale) external pure returns (uint256) {
        return amount / scale * price;
    }
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].line_number == 5
    assert "amount / scale * price" in findings[0].line_text


def test_flags_a_parenthesised_division_that_is_multiplied(tmp_path: Path) -> None:
    body = """
    function shares(uint256 assets, uint256 supply, uint256 total) external pure returns (uint256) {
        return (assets / total) * supply;
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_multiply_first_is_not_flagged(tmp_path: Path) -> None:
    body = """
    function quote(uint256 amount, uint256 price, uint256 scale) external pure returns (uint256) {
        return amount * price / scale;
    }
"""
    assert _scan(tmp_path, body) == []


def test_has_a_fix_hint() -> None:
    assert "Multiply first" in hint_for("A048")


def test_quiet_for_an_intentional_round_down(tmp_path: Path) -> None:
    # amount / unit * unit rounds the input down to a whole unit on purpose.
    body = """
    function roundDown(uint256 amount, uint256 unit) external pure returns (uint256) {
        return amount / unit * unit;
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_in_comments_and_for_a_division_followed_by_addition(tmp_path: Path) -> None:
    body = """
    function f(uint256 x, uint256 y, uint256 z) external pure returns (uint256) {
        // x / y * z would lose precision
        return x / y + z * 2;
    }
"""
    assert _scan(tmp_path, body) == []


def test_flags_a_parenthesised_divisor(tmp_path: Path) -> None:
    body = """
    function g(uint256 x, uint256 y, uint256 z) external pure returns (uint256) {
        return x / (y + 1) * z;
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_ignore_directive_and_reports_one_finding_per_line(tmp_path: Path) -> None:
    body = """
    function h(uint256 x, uint256 y, uint256 z) external pure returns (uint256) {
        // sibaudit:ignore-next-line
        return x / y * z + x / y * z;
    }
"""
    assert _scan(tmp_path, body) == []
    twice = """
    function h(uint256 x, uint256 y, uint256 z) external pure returns (uint256) {
        return x / y * z + x / y * z;
    }
"""
    assert len(_scan(tmp_path, twice)) == 1
