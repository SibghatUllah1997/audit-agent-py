from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths

IFACES = (
    "interface IERC20 {\n"
    "    function approve(address spender, uint256 amount) external returns (bool);\n"
    "}\n"
    "interface IRouter {\n"
    "    function swap(uint256 amountIn, uint256 minOut) external returns (uint256);\n"
    "}\n"
)


def _scan(tmp_path: Path, body: str) -> list:
    source = f"pragma solidity 0.8.20;\n{IFACES}contract C {{\n{body}\n}}\n"
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A042"]


def test_flags_approve_then_router_call(tmp_path: Path) -> None:
    body = (
        "IERC20 public token;\n"
        "IRouter public router;\n"
        "function zap(uint256 amountIn, uint256 minOut) external {\n"
        "    require(token.approve(address(router), amountIn));\n"
        "    router.swap(amountIn, minOut);\n"
        "}\n"
    )
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert "token.approve(address(router), amountIn)" in findings[0].line_text
    assert "forceApprove" in findings[0].message


def test_flags_cast_token_and_cast_spender(tmp_path: Path) -> None:
    body = (
        "function zap(address t, address r, uint256 amountIn) external {\n"
        "    IERC20(t).approve(r, amountIn);\n"
        "    IRouter(r).swap(amountIn, 1);\n"
        "}\n"
    )
    assert len(_scan(tmp_path, body)) == 1


def test_flags_unlimited_approve_before_call(tmp_path: Path) -> None:
    body = (
        "IERC20 public token;\n"
        "IRouter public router;\n"
        "function zap(uint256 amountIn) external {\n"
        "    token.approve(address(router), type(uint256).max);\n"
        "    router.swap(amountIn, 1);\n"
        "}\n"
    )
    assert len(_scan(tmp_path, body)) == 1


def test_zero_reset_before_is_quiet(tmp_path: Path) -> None:
    body = (
        "IERC20 public token;\n"
        "IRouter public router;\n"
        "function zap(uint256 amountIn) external {\n"
        "    token.approve(address(router), 0);\n"
        "    token.approve(address(router), amountIn);\n"
        "    router.swap(amountIn, 1);\n"
        "}\n"
    )
    assert _scan(tmp_path, body) == []


def test_zero_reset_after_call_is_quiet(tmp_path: Path) -> None:
    body = (
        "IERC20 public token;\n"
        "IRouter public router;\n"
        "function zap(uint256 amountIn) external {\n"
        "    token.approve(address(router), amountIn);\n"
        "    router.swap(amountIn, 1);\n"
        "    token.approve(address(router), 0);\n"
        "}\n"
    )
    assert _scan(tmp_path, body) == []


def test_reset_for_other_token_or_spender_still_flags(tmp_path: Path) -> None:
    body = (
        "IERC20 public token;\n"
        "IERC20 public other;\n"
        "IRouter public router;\n"
        "IRouter public backup;\n"
        "function zap(uint256 amountIn) external {\n"
        "    other.approve(address(router), 0);\n"
        "    token.approve(address(backup), 0);\n"
        "    token.approve(address(router), amountIn);\n"
        "    router.swap(amountIn, 1);\n"
        "}\n"
    )
    assert len(_scan(tmp_path, body)) == 1


def test_plain_allowance_setter_is_quiet(tmp_path: Path) -> None:
    body = (
        "IERC20 public token;\n"
        "function allow(address spender, uint256 amount) external {\n"
        "    require(token.approve(spender, amount));\n"
        "}\n"
    )
    assert _scan(tmp_path, body) == []


def test_force_approve_and_untyped_receiver_are_quiet(tmp_path: Path) -> None:
    body = (
        "IERC20 public token;\n"
        "IRouter public router;\n"
        "Pool public pool;\n"
        "function zap(uint256 amountIn) external {\n"
        "    token.forceApprove(address(router), amountIn);\n"
        "    pool.approve(address(router), amountIn);\n"
        "    router.swap(amountIn, 1);\n"
        "}\n"
    )
    assert _scan(tmp_path, body) == []


def test_comment_and_ignore_directive_are_quiet(tmp_path: Path) -> None:
    body = (
        "IERC20 public token;\n"
        "IRouter public router;\n"
        "function zap(uint256 amountIn) external {\n"
        "    // token.approve(address(router), amountIn);\n"
        "    // sibaudit:ignore-next-line\n"
        "    token.approve(address(router), amountIn);\n"
        "    router.swap(amountIn, 1);\n"
        "}\n"
    )
    assert _scan(tmp_path, body) == []
