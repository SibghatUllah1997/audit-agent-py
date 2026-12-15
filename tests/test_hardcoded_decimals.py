from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_paths

TOKEN_IFACE = (
    "interface IERC20 {\n"
    "    function decimals() external view returns (uint8);\n"
    "}\n"
)


def _scan(tmp_path: Path, body: str, *, token: bool = True) -> list:
    parts = ["pragma solidity ^0.8.20;\n"]
    if token:
        parts.append(TOKEN_IFACE)
    parts.append("contract C {\n")
    if token:
        parts.append("    IERC20 public token;\n")
    parts.append(body)
    parts.append("}\n")
    (tmp_path / "C.sol").write_text("".join(parts))
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A053"]


@pytest.mark.parametrize(
    "stmt",
    [
        "return amount * 1e18;",
        "return amount * 1E18;",
        "return 1e18 * amount;",
        "return amount / 1e18;",
        "return amount * 10**18;",
        "return amount * 10 ** 18;",
        "return amount * (10 ** 18);",
        "return (10**18) * amount;",
        "return amount * 10**uint256(18);",
        "return amount * 10 ** uint8(18);",
        "shares += amount * 1e18;",
        "amount *= 1e18;",
        "amount /= 10**18;",
    ],
)
def test_flags_hardcoded_18_decimal_scale(tmp_path: Path, stmt: str) -> None:
    body = f"function toShares(uint256 amount) external view returns (uint256) {{\n    {stmt}\n}}\n"
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert "1e18" in findings[0].message or "10**18" in findings[0].message
    assert "decimals()" in findings[0].message


@pytest.mark.parametrize(
    "stmt",
    [
        "return amount * (TEN ** uint256(token.decimals()));",
        "return amount * (10 ** uint256(token.decimals()));",
        "uint8 d = token.decimals();\n    return amount * 1e18 / (10 ** uint256(d));",
        "return 1e18;",
        "return amount + 1e18;",
        "return amount * 1e6;",
        "return amount * 10**6;",
        "return amount * 1e18 wei;",
        "// return amount * 1e18;",
    ],
)
def test_allows_decimals_call_or_unrelated_math(tmp_path: Path, stmt: str) -> None:
    body = (
        "uint256 private constant TEN = 10;\n"
        "function toShares(uint256 amount) external view returns (uint256) {\n"
        f"    {stmt}\n"
        "}\n"
    )
    assert not _scan(tmp_path, body)


def test_without_a_token_type_is_quiet(tmp_path: Path) -> None:
    body = (
        "function toShares(uint256 amount) external pure returns (uint256) {\n"
        "    return amount * 1e18;\n"
        "}\n"
    )
    assert not _scan(tmp_path, body, token=False)


def test_ignore_directive_skips_scale(tmp_path: Path) -> None:
    body = (
        "function toShares(uint256 amount) external view returns (uint256) {\n"
        "    // sibaudit:ignore-next-line\n"
        "    return amount * 1e18;\n"
        "}\n"
    )
    assert not _scan(tmp_path, body)


def test_reports_each_line_once(tmp_path: Path) -> None:
    body = (
        "function toShares(uint256 a, uint256 b) external view returns (uint256) {\n"
        "    uint256 x = a * 1e18;\n"
        "    return x + b * 10**18;\n"
        "}\n"
    )
    findings = _scan(tmp_path, body)
    assert [f.line_number for f in findings] == [8, 9]


def test_erc4626_typed_name_is_token_context(tmp_path: Path) -> None:
    source = (
        "pragma solidity ^0.8.20;\n"
        "interface IERC4626 {\n"
        "    function decimals() external view returns (uint8);\n"
        "}\n"
        "contract Vault {\n"
        "    IERC4626 public vault;\n"
        "    function toShares(uint256 amount) external view returns (uint256) {\n"
        "        return amount * 1e18;\n"
        "    }\n"
        "}\n"
    )
    (tmp_path / "V.sol").write_text(source)
    findings = [f for f in scan_paths([str(tmp_path)]) if f.code == "A053"]
    assert len(findings) == 1
    assert findings[0].line_number == 8
