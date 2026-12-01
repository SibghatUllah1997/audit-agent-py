from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths

HEADER = """
pragma solidity 0.8.20;
interface IERC20 {
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function permit(
        address owner, address spender, uint256 value, uint256 deadline,
        uint8 v, bytes32 r, bytes32 s
    ) external;
}
"""


def _scan(tmp_path: Path, body: str) -> list:
    (tmp_path / "C.sol").write_text(HEADER + body)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A044"]


def test_flags_transfer_from_a_parameter(tmp_path: Path) -> None:
    body = """
contract Pull {
    IERC20 public token;
    function pull(address from, uint256 amount) external {
        require(token.transferFrom(from, address(this), amount), "pull");
    }
}
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert "token.transferFrom(from" in findings[0].line_text
    assert '"from"' in findings[0].message


def test_flags_safe_transfer_from_and_library_forms(tmp_path: Path) -> None:
    body = """
contract Pull {
    using SafeERC20 for IERC20;
    IERC20 public token;
    function a(address user, uint256 amount) public {
        token.safeTransferFrom(user, address(this), amount);
    }
    function b(address token_, address user, uint256 amount) external {
        TransferHelper.safeTransferFrom(token_, user, msg.sender, amount);
    }
    function c(address src, address dst, uint256 amount) external {
        IERC20(address(token)).transferFrom((src), dst, amount);
    }
}
"""
    findings = _scan(tmp_path, body)
    assert [f.line_text.strip()[:22] for f in findings] == [
        "token.safeTransferFrom",
        "TransferHelper.safeTra",
        "IERC20(address(token))",
    ]


def test_pull_from_sender_stays_quiet(tmp_path: Path) -> None:
    body = """
contract Pull {
    IERC20 public token;
    function deposit(address to, uint256 amount) external {
        require(token.transferFrom(msg.sender, to, amount), "pull");
    }
    function onBehalf(address from, uint256 amount) external {
        require(from == msg.sender, "not owner");
        require(token.transferFrom(from, address(this), amount), "pull");
    }
    function viaSender(address from, uint256 amount) external {
        if (_msgSender() != from) revert();
        require(token.transferFrom(from, address(this), amount), "pull");
    }
}
"""
    assert _scan(tmp_path, body) == []


def test_permit_signed_by_from_stays_quiet(tmp_path: Path) -> None:
    body = """
contract Pull {
    IERC20 public token;
    function depositWithPermit(
        address from, uint256 amount, uint256 deadline, uint8 v, bytes32 r, bytes32 s
    ) external {
        token.permit(from, address(this), amount, deadline, v, r, s);
        require(token.transferFrom(from, address(this), amount), "pull");
    }
}
"""
    assert _scan(tmp_path, body) == []


def test_restricted_and_internal_functions_stay_quiet(tmp_path: Path) -> None:
    body = """
contract Pull {
    IERC20 public token;
    address public owner;
    function sweep(address from, uint256 amount) external onlyOwner {
        require(token.transferFrom(from, owner, amount), "pull");
    }
    function sweep2(address from, uint256 amount) external {
        require(msg.sender == owner, "owner");
        require(token.transferFrom(from, owner, amount), "pull");
    }
    function _pull(address from, uint256 amount) internal {
        require(token.transferFrom(from, address(this), amount), "pull");
    }
}
"""
    assert _scan(tmp_path, body) == []


def test_erc721_comments_and_ignore_stay_quiet(tmp_path: Path) -> None:
    body = """
interface IERC721 {
    function transferFrom(address from, address to, uint256 id) external;
}
contract Pull {
    IERC20 public token;
    IERC721 public nft;
    function move(address from, uint256 id, uint256 amount) external {
        nft.transferFrom(from, address(this), id);
        // token.transferFrom(from, address(this), amount);
        // sibaudit:ignore-next-line
        require(token.transferFrom(from, address(this), amount), "pull");
    }
}
"""
    assert _scan(tmp_path, body) == []
