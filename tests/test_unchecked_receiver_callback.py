from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A073"]


def test_flags_on_erc721_received_that_credits(tmp_path: Path) -> None:
    source = """
contract Vault {
    mapping(address => uint256) public credit;
    function onERC721Received(address, address, uint256, bytes calldata)
        external
        returns (bytes4)
    {
        credit[msg.sender] += 1;
        return this.onERC721Received.selector;
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 5
    assert '"onERC721Received"' in finding.message
    assert "operator" in finding.message
    assert "function onERC721Received" in finding.line_text
    hint = hint_for("A073", finding.message)
    assert "operator" in hint
    assert "address(this)" in hint


def test_flags_1155_and_batch_and_helper_side_effect(tmp_path: Path) -> None:
    source = """
contract Vault {
    uint256 public n;
    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        external
        returns (bytes4)
    {
        n += 1;
        return this.onERC1155Received.selector;
    }
    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external returns (bytes4) {
        _bump();
        return this.onERC1155BatchReceived.selector;
    }
    function _bump() internal {
        n += 1;
    }
}
"""
    findings = _scan(tmp_path, source)
    names = {f.message.split('"')[1] for f in findings}
    assert names == {"onERC1155Received", "onERC1155BatchReceived"}


def test_operator_is_this_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    mapping(address => uint256) public credit;
    function onERC721Received(address operator, address, uint256, bytes calldata)
        external
        returns (bytes4)
    {
        require(operator == address(this), "op");
        credit[msg.sender] += 1;
        return this.onERC721Received.selector;
    }
    function onERC1155Received(address operator, address, uint256, uint256, bytes calldata)
        external
        returns (bytes4)
    {
        if (operator != address(this)) revert();
        credit[msg.sender] += 1;
        return this.onERC1155Received.selector;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_msg_sender_token_check_and_modifier_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    address public nft;
    mapping(address => uint256) public credit;
    modifier onlyToken() {
        require(msg.sender == nft, "token");
        _;
    }
    function onERC721Received(address, address, uint256, bytes calldata)
        external
        returns (bytes4)
    {
        require(msg.sender == nft, "token");
        credit[tx.origin] += 1;
        return this.onERC721Received.selector;
    }
    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        external
        onlyToken
        returns (bytes4)
    {
        credit[msg.sender] += 1;
        return this.onERC1155Received.selector;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_selector_only_and_pure_are_quiet(tmp_path: Path) -> None:
    source = """
contract Receiver {
    function onERC721Received(address, address, uint256, bytes calldata)
        external
        pure
        returns (bytes4)
    {
        return 0x150b7a02;
    }
    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        external
        returns (bytes4)
    {
        return this.onERC1155Received.selector;
    }
    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external view returns (bytes4) {
        return this.onERC1155BatchReceived.selector;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_ignore_and_internal_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    uint256 public n;
    // sibaudit:ignore-next-line
    function onERC721Received(address, address, uint256, bytes calldata)
        external
        returns (bytes4)
    {
        n += 1;
        return this.onERC721Received.selector;
    }
    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        internal
        returns (bytes4)
    {
        n += 1;
        return this.onERC1155Received.selector;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_operator_bound_to_stored_address_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    address public module;
    uint256 public n;
    function onERC721Received(address operator, address, uint256, bytes calldata)
        external
        returns (bytes4)
    {
        require(operator == module, "module");
        n += 1;
        return this.onERC721Received.selector;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_explain_and_list_rules_include_a073() -> None:
    from sibaudit.rules import format_explain, format_rule_list, get_rule

    rule = get_rule("A073")
    assert rule is not None
    text = format_explain(rule)
    assert text.startswith("A073 (HIGH):")
    assert "operator" in text
    assert "function onERC721Received" in text
    assert "operator == address(this)" in text
    assert "A073  HIGH" in format_rule_list()
