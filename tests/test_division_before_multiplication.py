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
