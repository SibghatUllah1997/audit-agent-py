from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for

TOKENS = (
    "interface IERC20Permit {\n"
    "    function permit(\n"
    "        address owner, address spender, uint256 value, uint256 deadline,\n"
    "        uint8 v, bytes32 r, bytes32 s\n"
    "    ) external;\n"
    "    function allowance(address owner, address spender) external view returns (uint256);\n"
    "}\n"
    "interface IDai {\n"
    "    function permit(\n"
    "        address holder, address spender, uint256 nonce, uint256 expiry,\n"
    "        bool allowed, uint8 v, bytes32 r, bytes32 s\n"
    "    ) external;\n"
    "}\n"
)


def _scan(tmp_path: Path, body: str) -> list:
    source = f"pragma solidity 0.8.20;\n{TOKENS}contract C {{\n{body}\n}}\n"
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A046"]


def test_flags_bare_eip2612_permit(tmp_path: Path) -> None:
    body = """
    IERC20Permit token;
    function deposit(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        token.permit(msg.sender, address(this), amount, deadline, v, r, s);
    }
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert "token.permit(" in findings[0].line_text
    assert "try/catch" in findings[0].message


def test_flags_cast_receiver_and_dai_style(tmp_path: Path) -> None:
    body = """
    address token;
    IDai dai;
    function a(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        IERC20Permit(token).permit(msg.sender, address(this), amount, deadline, v, r, s);
    }
    function b(uint256 nonce, uint256 expiry, uint8 v, bytes32 r, bytes32 s) external {
        dai.permit(
            msg.sender, address(this), nonce, expiry, true, v, r, s
        );
    }
"""
    findings = _scan(tmp_path, body)
    assert [f.line_text.strip()[:20] for f in findings] == [
        "IERC20Permit(token).",
        "dai.permit(",
    ]


def test_flags_internal_helper(tmp_path: Path) -> None:
    body = """
    IERC20Permit token;
    function _usePermit(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s)
        internal
    {
        token.permit(msg.sender, address(this), amount, deadline, v, r, s);
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_try_catch_stays_quiet(tmp_path: Path) -> None:
    body = """
    IERC20Permit token;
    function a(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        try token.permit(msg.sender, address(this), amount, deadline, v, r, s) {} catch {}
    }
    function b(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        try
            IERC20Permit(address(token)).permit(
                msg.sender, address(this), amount, deadline, v, r, s
            )
        {} catch {}
    }
"""
    assert _scan(tmp_path, body) == []


def test_allowance_check_stays_quiet(tmp_path: Path) -> None:
    body = """
    IERC20Permit token;
    function a(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        if (token.allowance(msg.sender, address(this)) < amount) {
            token.permit(msg.sender, address(this), amount, deadline, v, r, s);
        }
    }
"""
    assert _scan(tmp_path, body) == []


def test_permit2_and_super_and_comments_stay_quiet(tmp_path: Path) -> None:
    body = """
    IPermit2 permit2;
    function a(PermitSingle calldata single, bytes calldata sig) external {
        permit2.permit(msg.sender, single, sig);
    }
    function permit(
        address owner, address spender, uint256 value, uint256 deadline,
        uint8 v, bytes32 r, bytes32 s
    ) public override {
        super.permit(owner, spender, value, deadline, v, r, s);
    }
    function b() external {
        // token.permit(msg.sender, address(this), 1, 2, 3, 0x0, 0x0);
    }
"""
    assert _scan(tmp_path, body) == []


def test_ignore_next_line_suppresses(tmp_path: Path) -> None:
    body = """
    IERC20Permit token;
    function a(uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {
        // sibaudit:ignore-next-line
        token.permit(msg.sender, address(this), amount, deadline, v, r, s);
    }
"""
    assert _scan(tmp_path, body) == []


def test_hint_mentions_try_catch() -> None:
    assert "try/catch" in hint_for("A046")
