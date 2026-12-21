from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A060"]


def test_flags_hash_of_msg_sender(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function deploy() external returns (address) {
        return address(new Widget{salt: keccak256(abi.encodePacked(msg.sender))}());
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 6
    assert "create2 salt" in finding.message
    assert "frontrunner" in finding.message
    assert "new Widget{salt:" in finding.line_text
    hint = hint_for("A060", finding.message)
    assert "nonce" in hint
    assert "salt" in hint


def test_flags_sender_cast_timestamp_number_and_origin(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function a() external returns (address) {
        return address(new Widget{salt: bytes32(uint256(uint160(msg.sender)))}());
    }
    function b() external returns (address) {
        return address(new Widget{salt: bytes32(uint256(block.timestamp))}());
    }
    function c() external returns (address) {
        return address(new Widget{salt: bytes32(uint256(now))}());
    }
    function d() external returns (address) {
        return address(new Widget{salt: bytes32(block.number)}());
    }
    function e() external returns (address) {
        return address(new Widget{salt: bytes32(uint256(uint160(tx.origin)))}());
    }
    function f() external returns (address) {
        return address(new Widget{salt: bytes32(uint256(uint160(address(this))))}());
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [6, 9, 12, 15, 18, 21]


def test_flags_hash_of_sender_and_timestamp_together(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function deploy() external returns (address) {
        return address(
            new Widget{salt: keccak256(abi.encodePacked(msg.sender, block.timestamp))}()
        );
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "block.timestamp" in findings[0].line_text


def test_flags_local_copy_of_a_weak_salt(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function deploy() external returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(msg.sender));
        return address(new Widget{salt: salt}());
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 7
    assert "new Widget{salt: salt}" in findings[0].line_text


def test_flags_value_and_salt_options_in_either_order(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function a() external payable returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(msg.sender));
        return address(new Widget{value: msg.value, salt: salt}());
    }
    function b() external payable returns (address) {
        bytes32 salt = keccak256(abi.encodePacked(msg.sender));
        return address(new Widget{salt: salt, value: 0}());
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [7, 11]


def test_flags_multiline_new_and_create2_library(tmp_path: Path) -> None:
    source = """
contract Widget {}
library Create2 {
    function deploy(uint256, bytes32, bytes memory) internal returns (address) {}
}
contract Factory {
    function a() external returns (address) {
        return address(
            new Widget{
                salt: keccak256(abi.encodePacked(msg.sender))
            }()
        );
    }
    function b(bytes memory code) external returns (address) {
        return Create2.deploy(0, keccak256(abi.encodePacked(msg.sender)), code);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [10, 16]
    assert "new Widget{" in findings[0].line_text
    assert "Create2.deploy" in findings[1].line_text


def test_flags_assembly_create2_with_caller_or_timestamp(tmp_path: Path) -> None:
    source = """
contract Factory {
    function a(bytes memory code) external returns (address addr) {
        assembly {
            addr := create2(0, add(code, 0x20), mload(code), caller())
        }
    }
    function b(bytes memory code) external returns (address addr) {
        assembly {
            addr := create2(0, add(code, 0x20), mload(code), timestamp())
        }
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [6, 11]
    assert "create2(" in findings[0].line_text
    assert "caller()" in findings[0].line_text


def test_nonce_or_parameter_salt_is_quiet(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    uint256 public nextSalt;
    function a(bytes32 nonce) external returns (address) {
        return address(new Widget{salt: keccak256(abi.encodePacked(msg.sender, nonce))}());
    }
    function b(bytes32 salt) external returns (address) {
        return address(new Widget{salt: salt}());
    }
    function c() external returns (address) {
        return address(new Widget{salt: keccak256(abi.encodePacked(nextSalt))}());
    }
    function d() external returns (address) {
        return address(new Widget());
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_not_a_salt(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function deploy(bytes32 nonce) external returns (address) {
        // new Widget{salt: keccak256(abi.encodePacked(msg.sender))}()
        /* new Widget{salt: keccak256(abi.encodePacked(msg.sender))}() */
        string memory note = "new Widget{salt: keccak256(abi.encodePacked(msg.sender))}()";
        return address(new Widget{salt: keccak256(abi.encodePacked(msg.sender, nonce))}());
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function deploy() external returns (address) {
        // sibaudit:ignore-next-line
        return address(new Widget{salt: keccak256(abi.encodePacked(msg.sender))}());
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_named_function_create2_outside_assembly_is_quiet(tmp_path: Path) -> None:
    source = """
contract Factory {
    function create2(bytes32 salt, bytes memory code) external returns (address) {
        salt;
        code;
        return address(0);
    }
}
"""
    assert _scan(tmp_path, source) == []
