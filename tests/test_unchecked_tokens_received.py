from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A075"]


def test_flags_tokens_received_that_credits(tmp_path: Path) -> None:
    source = """
contract Vault {
    uint256 public deposited;
    function tokensReceived(
        address,
        address,
        address,
        uint256 amount,
        bytes calldata,
        bytes calldata
    ) external {
        deposited += amount;
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 5
    assert '"tokensReceived"' in finding.message
    assert "msg.sender" in finding.message
    assert "token" in finding.message
    assert "function tokensReceived" in finding.line_text
    hint = hint_for("A075", finding.message)
    assert "msg.sender" in hint
    assert "token" in hint


def test_flags_helper_side_effect_and_external_call(tmp_path: Path) -> None:
    source = """
contract Vault {
    uint256 public n;
    function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata)
        external
    {
        _bump();
    }
    function _bump() internal {
        n += 1;
    }
}
contract Spender {
    function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata)
        external
    {
        payable(msg.sender).call("");
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 2
    names = {f.message.split('"')[1] for f in findings}
    assert names == {"tokensReceived"}


def test_msg_sender_is_token_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    address public immutable token;
    uint256 public deposited;
    constructor(address token_) {
        require(token_ != address(0), "zero");
        token = token_;
    }
    function tokensReceived(
        address,
        address,
        address,
        uint256 amount,
        bytes calldata,
        bytes calldata
    ) external {
        require(msg.sender == token, "token");
        deposited += amount;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_only_token_modifier_and_allowlist_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    mapping(address => bool) public isToken;
    uint256 public n;
    modifier onlyToken() {
        require(isToken[msg.sender], "token");
        _;
    }
    function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata)
        external
        onlyToken
    {
        n += 1;
    }
}
contract Other {
    mapping(address => bool) public allowed;
    uint256 public n;
    function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata)
        external
    {
        require(allowed[msg.sender], "token");
        n += 1;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_operator_check_alone_is_not_enough(tmp_path: Path) -> None:
    source = """
contract Vault {
    uint256 public deposited;
    function tokensReceived(
        address operator,
        address,
        address,
        uint256 amount,
        bytes calldata,
        bytes calldata
    ) external {
        require(operator == address(this), "op");
        deposited += amount;
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert '"tokensReceived"' in findings[0].message


def test_no_side_effect_internal_ignore_comments_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    uint256 public deposited;
    function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata)
        external
    {}
    function tokensReceived(bytes32) internal {
        deposited += 1;
    }
    function tokensReceived(uint256) public view returns (uint256) {
        return deposited;
    }
    // sibaudit:ignore-next-line
    function tokensReceived(address, address, address, uint256 amount, bytes memory, bytes memory)
        public
    {
        deposited += amount;
    }
    function keep(address, address, address, uint256, bytes calldata, bytes calldata) external {
        // deposited += 1;
        string memory note = "tokensReceived deposited += amount";
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_explain_and_list_rules_include_a075() -> None:
    from sibaudit.rules import format_explain, format_rule_list, get_rule

    rule = get_rule("A075")
    assert rule is not None
    text = format_explain(rule)
    assert text.startswith("A075 (HIGH):")
    assert "tokensReceived" in text
    assert "msg.sender" in text
    assert "A075  HIGH" in format_rule_list()
