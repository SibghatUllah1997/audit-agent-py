from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A066"]


def test_flags_uniswap_v3_flash_callback(tmp_path: Path) -> None:
    source = """
contract Flash {
    uint256 public fee0;
    function uniswapV3FlashCallback(uint256 fee0_, uint256, bytes calldata) external {
        fee0 = fee0_;
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 5
    assert '"uniswapV3FlashCallback"' in finding.message
    assert "msg.sender" in finding.message
    assert "pool" in finding.message.lower()
    assert "function uniswapV3FlashCallback" in finding.line_text
    hint = hint_for("A066", finding.message)
    assert "msg.sender" in hint
    assert "pair" in hint.lower() or "verifyCallback" in hint


def test_flags_v2_pancake_aave_balancer_and_erc3156(tmp_path: Path) -> None:
    source = """
contract Flash {
    uint256 public n;
    function uniswapV2Call(address, uint, uint, bytes calldata) external { n = 1; }
    function pancakeCall(address, uint, uint, bytes calldata) external { n = 1; }
    function onFlashLoan(address, address, uint, uint, bytes calldata) external returns (bytes32) {
        n = 1;
        return bytes32(0);
    }
    function executeOperation(
        address[] calldata,
        uint[] calldata,
        uint[] calldata,
        address,
        bytes calldata
    ) external returns (bool) {
        n = 1;
        return true;
    }
    function receiveFlashLoan(
        address[] memory,
        uint[] memory,
        uint[] memory,
        bytes memory
    ) external {
        n = 1;
    }
    function uniswapV3SwapCallback(int256, int256, bytes calldata) external { n = 1; }
}
"""
    findings = _scan(tmp_path, source)
    names = [f.message for f in findings]
    assert len(findings) == 6
    for name in (
        "uniswapV2Call",
        "pancakeCall",
        "onFlashLoan",
        "executeOperation",
        "receiveFlashLoan",
        "uniswapV3SwapCallback",
    ):
        assert any(f'"{name}"' in msg for msg in names), name


def test_sender_equals_pair_is_quiet(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public immutable pair;
    constructor(address who) { pair = who; }
    function uniswapV2Call(address, uint, uint, bytes calldata) external {
        require(msg.sender == pair, "pair");
    }
}
contract Other {
    address public pool;
    function uniswapV3FlashCallback(uint256, uint256, bytes calldata) external {
        require(pool == msg.sender);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_if_not_pool_revert_is_quiet(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pool;
    function uniswapV3FlashCallback(uint256, uint256, bytes calldata) external {
        if (msg.sender != pool) revert();
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_factory_get_pair_and_verify_callback_are_quiet(tmp_path: Path) -> None:
    source = """
interface IFactory {
    function getPair(address, address) external view returns (address);
}
contract V2 {
    IFactory public factory;
    address public token0;
    address public token1;
    function uniswapV2Call(address, uint, uint, bytes calldata) external {
        require(IFactory(factory).getPair(token0, token1) == msg.sender);
    }
}
contract V3 {
    function uniswapV3SwapCallback(int256, int256, bytes calldata) external {
        CallbackValidation.verifyCallback(factory, tokenIn, tokenOut, fee);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_only_pool_modifier_and_only_role_are_quiet(tmp_path: Path) -> None:
    source = """
contract Flash {
    address public pool;
    modifier onlyPool() {
        require(msg.sender == pool);
        _;
    }
    function uniswapV3FlashCallback(uint256, uint256, bytes calldata) external onlyPool {}
}
contract Aave {
    function executeOperation(
        address[] calldata,
        uint[] calldata,
        uint[] calldata,
        address,
        bytes calldata
    ) external onlyRole(LIQUIDATOR_ROLE) returns (bool) {
        return true;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_owner_helper_is_quiet(tmp_path: Path) -> None:
    source = """
contract Flash {
    function onFlashLoan(address, address, uint, uint, bytes calldata) external returns (bytes32) {
        _checkOwner();
        return bytes32(0);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_internal_view_and_unrelated_names_are_quiet(tmp_path: Path) -> None:
    source = """
contract Flash {
    function uniswapV3FlashCallback(uint256, uint256, bytes calldata) internal {}
    function onFlashLoan(address, address, uint, uint, bytes calldata) private {}
    function receiveFlashLoan(
        address[] memory,
        uint[] memory,
        uint[] memory,
        bytes memory
    ) external view {}
    function flash(address, uint) external {}
    function callback() external {}
}
"""
    assert _scan(tmp_path, source) == []


def test_multiline_header_is_flagged_on_the_function_line(tmp_path: Path) -> None:
    source = """
contract Flash {
    uint256 public fee0;
    function uniswapV3FlashCallback(
        uint256 fee0_,
        uint256,
        bytes calldata
    )
        external
    {
        fee0 = fee0_;
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 5


def test_comments_and_strings_are_not_a_pool_check(tmp_path: Path) -> None:
    source = """
contract Flash {
    uint256 public fee0;
    function uniswapV3FlashCallback(uint256 fee0_, uint256, bytes calldata) external {
        // require(msg.sender == pool);
        /* verifyCallback(factory, key) */
        string memory note = "msg.sender == pair";
        fee0 = fee0_;
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Flash {
    // sibaudit:ignore-next-line
    function uniswapV3FlashCallback(uint256, uint256, bytes calldata) external {}
}
"""
    assert _scan(tmp_path, source) == []
