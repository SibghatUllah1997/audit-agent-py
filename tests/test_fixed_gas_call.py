from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_paths


def _scan(tmp_path: Path, body: str) -> list:
    source = f"pragma solidity ^0.8.20;\ncontract C {{\n{body}\n}}\n"
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A051"]


@pytest.mark.parametrize(
    "stmt",
    [
        "(bool ok, ) = target.call{gas: 50000}(data);",
        "(bool ok, ) = target.call{value: amount, gas: 30_000}(data);",
        "(bool ok, ) = target.call{gas: 50000, value: amount}(data);",
        "(bool ok, ) = target.staticcall{gas: 2 * 1000}(data);",
        "(bool ok, ) = target.delegatecall{gas: 100000}(data);",
        "(bool ok, ) = target.call.gas(2300)(data);",
    ],
)
def test_flags_hardcoded_gas(tmp_path: Path, stmt: str) -> None:
    body = (
        "function notify(address target, bytes calldata data, uint256 amount) external {\n"
        f"    {stmt}\n"
        "    require(ok);\n"
        "}\n"
    )
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "LOW"
    assert findings[0].line_number == 4
    assert "hardcoded" in findings[0].message


@pytest.mark.parametrize(
    "stmt",
    [
        "(bool ok, ) = target.call(data);",
        "(bool ok, ) = target.call{value: amount}(data);",
        "(bool ok, ) = target.call{gas: gasLeft}(data);",
        "(bool ok, ) = target.call{gas: gasleft() / 2}(data);",
        "// target.call{gas: 50000}(data);",
        "target.transfer(amount);",
    ],
)
def test_allows_calls_without_hardcoded_gas(tmp_path: Path, stmt: str) -> None:
    body = (
        "function notify(address target, bytes calldata data, uint256 amount, uint256 gasLeft)\n"
        "    external\n"
        "{\n"
        f"    {stmt}\n"
        "    ok;\n"
        "}\n"
    )
    assert not _scan(tmp_path, body)


def test_ignore_directive_skips_call(tmp_path: Path) -> None:
    body = (
        "function notify(address target, bytes calldata data) external {\n"
        "    // sibaudit:ignore-next-line\n"
        "    (bool ok, ) = target.call{gas: 50000}(data);\n"
        "    require(ok);\n"
        "}\n"
    )
    assert not _scan(tmp_path, body)


def test_reports_each_call_once(tmp_path: Path) -> None:
    body = (
        "function notify(address a, address b, bytes calldata data) external {\n"
        "    (bool ok, ) = a.call{gas: 50000}(data);\n"
        "    (bool ok2, ) = b.staticcall{gas: 60000}(data);\n"
        "    require(ok && ok2);\n"
        "}\n"
    )
    findings = _scan(tmp_path, body)
    assert [f.line_number for f in findings] == [4, 5]
