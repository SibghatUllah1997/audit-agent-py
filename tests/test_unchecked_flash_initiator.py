from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A067"]


def test_flags_uniswap_v2_call_without_initiator_check(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public immutable pair;
    uint256 public borrowed;
    constructor(address who) {
        require(who != address(0), "zero");
        pair = who;
    }
    function uniswapV2Call(address sender, uint256 amount0, uint256, bytes calldata)
        external
    {
        require(msg.sender == pair, "pair");
        borrowed = amount0;
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 10
    assert '"uniswapV2Call"' in finding.message
    assert "sender" in finding.message
    assert "address(this)" in finding.message
    assert "function uniswapV2Call" in finding.line_text
    hint = hint_for("A067", finding.message)
    assert "address(this)" in hint
    assert "sender" in hint.lower() or "initiator" in hint.lower()


def test_flags_pancake_erc3156_and_aave(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public immutable pair;
    constructor(address who) { pair = who; }
    function pancakeCall(address sender, uint, uint, bytes calldata) external {
        require(msg.sender == pair);
    }
    function onFlashLoan(address initiator, address, uint, uint, bytes calldata)
        external returns (bytes32)
    {
        require(msg.sender == pair);
        return bytes32(0);
    }
    function executeOperation(
        address[] calldata,
        uint[] calldata,
        uint[] calldata,
        address initiator,
        bytes calldata
    ) external returns (bool) {
        require(msg.sender == pair);
        return true;
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 3
    names = " ".join(f.message for f in findings)
    assert '"pancakeCall"' in names
    assert '"onFlashLoan"' in names
    assert '"executeOperation"' in names


def test_unnamed_initiator_on_v2_call_is_flagged(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pair;
    function uniswapV2Call(address, uint, uint, bytes calldata) external {
        require(msg.sender == pair);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "the initiator" in findings[0].message


def test_initiator_equals_this_is_quiet(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pair;
    function uniswapV2Call(address sender, uint, uint, bytes calldata) external {
        require(msg.sender == pair);
        require(sender == address(this), "initiator");
    }
}
contract Other {
    address public lender;
    function onFlashLoan(address initiator, address, uint, uint, bytes calldata)
        external returns (bytes32)
    {
        require(msg.sender == lender);
        require(address(this) == initiator);
        return bytes32(0);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_initiator_equals_owner_is_quiet(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pair;
    address public owner;
    function uniswapV2Call(address sender, uint, uint, bytes calldata) external {
        require(msg.sender == pair);
        if (sender != owner) revert();
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_zero_address_check_is_not_an_initiator_check(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pair;
    function uniswapV2Call(address sender, uint, uint, bytes calldata) external {
        require(msg.sender == pair);
        require(sender != address(0));
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1


def test_msg_sender_pool_check_is_not_an_initiator_check(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pair;
    function uniswapV2Call(address sender, uint, uint, bytes calldata) external {
        require(msg.sender == pair);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "sender" in findings[0].message


def test_v3_flash_and_balancer_without_initiator_arg_are_quiet(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pool;
    function uniswapV3FlashCallback(uint256, uint256, bytes calldata) external {
        require(msg.sender == pool);
    }
    function uniswapV3SwapCallback(int256, int256, bytes calldata) external {
        require(msg.sender == pool);
    }
    function receiveFlashLoan(
        address[] memory,
        uint[] memory,
        uint[] memory,
        bytes memory
    ) external {
        require(msg.sender == pool);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_internal_and_unrelated_names_are_quiet(tmp_path: Path) -> None:
    source = """
contract Flash {
    function uniswapV2Call(address sender, uint, uint, bytes calldata) internal {}
    function flash(address sender) external {}
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_not_an_initiator_check(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pair;
    function uniswapV2Call(address sender, uint, uint, bytes calldata) external {
        require(msg.sender == pair);
        // require(sender == address(this));
        /* initiator == address(this) */
        string memory note = "sender == address(this)";
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pair;
    // sibaudit:ignore-next-line
    function uniswapV2Call(address sender, uint, uint, bytes calldata) external {
        require(msg.sender == pair);
    }
}
"""
    assert _scan(tmp_path, source) == []
