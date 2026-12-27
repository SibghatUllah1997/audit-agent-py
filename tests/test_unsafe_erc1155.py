from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A072"]


def test_flags_mint_and_mint_batch_in_erc1155(tmp_path: Path) -> None:
    source = """
contract MultiToken {
    function balanceOfBatch(address[] calldata, uint256[] calldata)
        external view returns (uint256[] memory);
    function mint(address to, uint256 id, uint256 amount) external {
        _mint(to, id, amount, "");
    }
    function mintMany(address to, uint256[] memory ids, uint256[] memory amounts) external {
        _mintBatch(to, ids, amounts, "");
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 2
    assert all(f.severity == "HIGH" for f in findings)
    kinds = " ".join(f.message for f in findings)
    assert "_mint()" in kinds
    assert "_mintBatch()" in kinds
    texts = " ".join(f.line_text for f in findings)
    assert "_mint(to, id, amount, \"\")" in texts
    assert "_mintBatch(to, ids, amounts, \"\")" in texts
    hint = hint_for("A072", findings[0].message)
    assert "_doSafeTransferAcceptanceCheck" in hint or "safeTransferFrom" in hint


def test_flags_transfer_from_and_inherits_1155(tmp_path: Path) -> None:
    source = """
contract ERC1155 {}
contract Game is ERC1155 {
    function move(address from, address to, uint256 id, uint256 amount) external {
        transferFrom(from, to, id, amount);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "transferFrom()" in findings[0].message
    assert "transferFrom(from, to, id, amount)" in findings[0].line_text


def test_acceptance_check_and_safe_transfer_are_quiet(tmp_path: Path) -> None:
    source = """
contract MultiToken {
    function balanceOfBatch(address[] calldata, uint256[] calldata)
        external view returns (uint256[] memory);
    function mint(address to, uint256 id, uint256 amount) external {
        _mint(to, id, amount, "");
        _doSafeTransferAcceptanceCheck(msg.sender, address(0), to, id, amount, "");
    }
    function mintMany(address to, uint256[] memory ids, uint256[] memory amounts) external {
        _mintBatch(to, ids, amounts, "");
        _doSafeBatchTransferAcceptanceCheck(msg.sender, address(0), to, ids, amounts, "");
    }
    function give(address to, uint256 id, uint256 amount) external {
        safeTransferFrom(msg.sender, to, id, amount, "");
    }
    function giveMany(address to, uint256[] memory ids, uint256[] memory amounts) external {
        safeBatchTransferFrom(msg.sender, to, ids, amounts, "");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_helper_acceptance_check_and_mint_to_this_are_quiet(tmp_path: Path) -> None:
    source = """
contract MultiToken is IERC1155 {
    function mint(address to, uint256 id, uint256 amount) external {
        _mint(to, id, amount, "");
        _notify(to, id, amount);
    }
    function _notify(address to, uint256 id, uint256 amount) internal {
        _doSafeTransferAcceptanceCheck(msg.sender, address(0), to, id, amount, "");
    }
    function stash(uint256 id, uint256 amount) external {
        _mint(address(this), id, amount, "");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_erc20_and_erc721_mint_stay_quiet(tmp_path: Path) -> None:
    source = """
contract Token {
    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
contract Nft {
    function tokenURI(uint256) external view returns (string memory);
    function mint(address to, uint256 id) external {
        _mint(to, id);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_function_header_comments_and_ignore_are_quiet(tmp_path: Path) -> None:
    source = """
contract MultiToken {
    function uri(uint256) external view returns (string memory) { return ""; }
    function balanceOfBatch(address[] calldata, uint256[] calldata)
        external view returns (uint256[] memory);
    function _mint(address to, uint256 id, uint256 amount, bytes memory data) internall virtual {}
    function mint(address to, uint256 id, uint256 amount) external {
        // _mint(to, id, amount, "");
        /* _mintBatch(to, ids, amounts, ""); */
        string memory note = "_mint(to, id, amount, \\"\\")";
        // sibaudit:ignore-next-line
        _mint(to, id, amount, "");
        note;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_two_arg_mint_in_erc1155_is_not_this_rule(tmp_path: Path) -> None:
    source = """
contract MultiToken {
    function balanceOfBatch(address[] calldata, uint256[] calldata)
        external view returns (uint256[] memory);
    function mint(address to, uint256 id) external {
        _mint(to, id);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_direct_onERC1155Received_call_is_quiet(tmp_path: Path) -> None:
    source = """
interface IERC1155Receiver {
    function onERC1155Received(address, address, uint256, uint256, bytes calldata)
        external returns (bytes4);
}
contract MultiToken {
    function balanceOfBatch(address[] calldata, uint256[] calldata)
        external view returns (uint256[] memory);
    function mint(address to, uint256 id, uint256 amount) external {
        _mint(to, id, amount, "");
        IERC1155Receiver(to).onERC1155Received(msg.sender, address(0), id, amount, "");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_explain_and_list_rules_include_a072() -> None:
    from sibaudit.rules import format_explain, format_rule_list, get_rule

    rule = get_rule("A072")
    assert rule is not None
    text = format_explain(rule)
    assert text.startswith("A072 (HIGH):")
    assert "onERC1155Received" in text
    assert "_mint(to, id, amount" in text
    assert "_doSafeTransferAcceptanceCheck" in text
    assert "A072  HIGH" in format_rule_list()
