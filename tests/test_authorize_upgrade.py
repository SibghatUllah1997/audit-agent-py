from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A058"]


def test_flags_empty_authorize_upgrade(tmp_path: Path) -> None:
    source = """
contract Vault {
    function _authorizeUpgrade(address) internal {}
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 4
    assert "_authorizeUpgrade()" in finding.message
    assert "anyone can replace" in finding.message
    assert "function _authorizeUpgrade(address) internal {}" in finding.line_text
    hint = hint_for("A058", finding.message)
    assert "onlyOwner" in hint
    assert "msg.sender" in hint


def test_flags_override_virtual_and_name_without_underscore(tmp_path: Path) -> None:
    source = """
contract Vault {
    function _authorizeUpgrade(address newImplementation) internal virtual override {}
    function authorizeUpgrade(address) public {}
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 2
    assert findings[0].line_number == 4
    assert findings[1].line_number == 5
    assert "authorizeUpgrade(address) public" in findings[1].line_text


def test_flags_multiline_header(tmp_path: Path) -> None:
    source = """
contract Vault {
    function _authorizeUpgrade(address newImplementation)
        internal
        override
    {
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 4


def test_only_owner_modifier_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    address public owner;
    modifier onlyOwner() {
        require(msg.sender == owner);
        _;
    }
    function _authorizeUpgrade(address) internal onlyOwner {}
}
"""
    assert _scan(tmp_path, source) == []


def test_only_role_and_restricted_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    function _authorizeUpgrade(address) internal onlyRole(UPGRADER_ROLE) {}
}

contract Other {
    function _authorizeUpgrade(address) internal restricted {}
}
"""
    assert _scan(tmp_path, source) == []


def test_sender_check_in_body_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    address public owner;
    function _authorizeUpgrade(address) internal {
        require(msg.sender == owner, "not owner");
    }
}

contract Other {
    function _authorizeUpgrade(address) internal {
        if (msg.sender != owner) revert();
    }
}

contract Third {
    function _authorizeUpgrade(address) internal {
        _checkOwner();
    }
}

contract Fourth {
    function _authorizeUpgrade(address) internal {
        require(hasRole(UPGRADER_ROLE, msg.sender));
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_implementation_whitelist_without_caller_check_is_flagged(tmp_path: Path) -> None:
    source = """
contract Vault {
    address public implementation;
    function _authorizeUpgrade(address newImplementation) internal {
        require(newImplementation != address(0));
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "require(newImplementation != address(0));" not in findings[0].line_text


def test_other_function_names_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    function upgradeTo(address) external {}
    function _authorize(address) internal {}
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_not_a_check(tmp_path: Path) -> None:
    source = """
contract Vault {
    function _authorizeUpgrade(address) internal {
        // require(msg.sender == owner);
        /* onlyOwner */
        string memory note = "onlyOwner msg.sender";
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Vault {
    // sibaudit:ignore-next-line
    function _authorizeUpgrade(address) internal {}
}
"""
    assert _scan(tmp_path, source) == []
