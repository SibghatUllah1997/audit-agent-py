from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_paths


def _scan(tmp_path: Path, body: str) -> list:
    source = f"pragma solidity ^0.8.20;\ncontract C {{\n{body}\n}}\n"
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A052"]


@pytest.mark.parametrize(
    ("params", "stmt", "target"),
    [
        ("uint256 amount", "stored = uint128(amount);", "uint128"),
        ("uint amount", "stored = uint128(amount);", "uint128"),
        ("uint256 amount", "packed = uint64( amount );", "uint64"),
        ("int256 delta", "small = int96(delta);", "int96"),
        ("uint128 amount", "packed = uint64(amount);", "uint64"),
    ],
)
def test_flags_narrowing_cast_of_argument(
    tmp_path: Path, params: str, stmt: str, target: str
) -> None:
    body = f"function set({params}) external {{\n    {stmt}\n}}\n"
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].line_number == 4
    assert target in findings[0].message


@pytest.mark.parametrize(
    ("params", "stmt"),
    [
        # Same or wider target keeps every bit.
        ("uint128 amount", "wide = uint256(amount);"),
        ("uint64 amount", "same = uint64(amount);"),
        # Not a parameter.
        ("uint256 amount", "packed = uint64(block.number);"),
        # SafeCast style helper is a call, not a cast.
        ("uint256 amount", "stored = amount.toUint128();"),
        # Arrays are not plain integers.
        ("uint256[] calldata amounts", "stored = uint128(amounts[0]);"),
        # Commented out.
        ("uint256 amount", "// stored = uint128(amount);"),
    ],
)
def test_allows_safe_or_unrelated_casts(tmp_path: Path, params: str, stmt: str) -> None:
    body = f"function set({params}) external {{\n    {stmt}\n}}\n"
    assert not _scan(tmp_path, body)


@pytest.mark.parametrize(
    "guard",
    [
        "require(amount <= type(uint128).max, \"too big\");",
        "if (amount > type(uint128).max) revert TooBig();",
    ],
)
def test_bound_check_before_cast_is_quiet(tmp_path: Path, guard: str) -> None:
    body = (
        "function set(uint256 amount) external {\n"
        f"    {guard}\n"
        "    stored = uint128(amount);\n"
        "}\n"
    )
    assert not _scan(tmp_path, body)


def test_bound_check_after_cast_still_flags(tmp_path: Path) -> None:
    body = (
        "function set(uint256 amount) external {\n"
        "    stored = uint128(amount);\n"
        "    require(amount <= type(uint128).max);\n"
        "}\n"
    )
    assert [f.line_number for f in _scan(tmp_path, body)] == [4]


def test_ignore_directive_skips_cast(tmp_path: Path) -> None:
    body = (
        "function set(uint256 amount) external {\n"
        "    // sibaudit:ignore-next-line\n"
        "    stored = uint128(amount);\n"
        "}\n"
    )
    assert not _scan(tmp_path, body)


def test_reports_line_once_and_each_line(tmp_path: Path) -> None:
    body = (
        "function set(uint256 a, uint256 b) external {\n"
        "    pair = (uint128(a), uint128(b));\n"
        "    last = uint32(b);\n"
        "}\n"
    )
    assert [f.line_number for f in _scan(tmp_path, body)] == [4, 5]


def test_modifier_args_and_returns_are_not_the_body(tmp_path: Path) -> None:
    body = (
        "function set(uint256 amount)\n"
        "    external\n"
        "    onlyRole(uint8(1))\n"
        "    returns (uint128)\n"
        "{\n"
        "    return uint128(amount);\n"
        "}\n"
    )
    assert [f.line_number for f in _scan(tmp_path, body)] == [8]
