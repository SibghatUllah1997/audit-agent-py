from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A061"]


def test_flags_bytes32_zero(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function deploy() external returns (address) {
        return address(new Widget{salt: bytes32(0)}());
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 6
    assert "create2 salt is a constant" in finding.message
    assert "frontrunner" in finding.message
    assert "bytes32(0)" in finding.line_text
    hint = hint_for("A061", finding.message)
    assert "nonce" in hint
    assert "salt" in hint


def test_flags_bare_zero_hex_and_uint_cast(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function a() external returns (address) {
        return address(new Widget{salt: 0}());
    }
    function b() external returns (address) {
        return address(new Widget{salt: 0x00}());
    }
    function c() external returns (address) {
        return address(new Widget{salt: bytes32(uint256(1))}());
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [6, 9, 12]


def test_flags_named_constant_and_local_copy(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    bytes32 public constant DEPLOY_SALT = bytes32(uint256(1));
    function a() external returns (address) {
        return address(new Widget{salt: DEPLOY_SALT}());
    }
    function b() external returns (address) {
        bytes32 salt = bytes32(0);
        return address(new Widget{salt: salt}());
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [7, 11]


def test_flags_assembly_and_library_deploy(tmp_path: Path) -> None:
    source = """
contract Widget {}
library Create2 {
    function deploy(uint256, bytes32, bytes memory) internal returns (address) {}
}
contract Factory {
    function a(bytes memory code) external returns (address addr) {
        assembly {
            addr := create2(0, add(code, 0x20), mload(code), 0)
        }
    }
    function b(bytes memory code) external returns (address) {
        return Create2.deploy(0, bytes32(0), code);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [10, 14]
    assert "create2(" in findings[0].line_text
    assert "Create2.deploy" in findings[1].line_text


def test_parameter_or_counter_salt_is_quiet(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    uint256 public nextSalt;
    function a(bytes32 salt) external returns (address) {
        return address(new Widget{salt: salt}());
    }
    function b(bytes32 nonce) external returns (address) {
        return address(new Widget{salt: keccak256(abi.encodePacked(msg.sender, nonce))}());
    }
    function c() external returns (address) {
        return address(new Widget{salt: keccak256(abi.encodePacked(nextSalt))}());
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_weak_sender_salt_is_left_to_a060(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function deploy() external returns (address) {
        return address(new Widget{salt: keccak256(abi.encodePacked(msg.sender))}());
    }
}
"""
    path = tmp_path / "C.sol"
    path.write_text("pragma solidity 0.8.20;\n" + source)
    findings = scan_paths([str(path)])
    codes = [f.code for f in findings if f.code in {"A060", "A061"}]
    assert codes == ["A060"]


def test_comments_and_strings_are_not_a_salt(tmp_path: Path) -> None:
    source = """
contract Widget {}
contract Factory {
    function deploy(bytes32 nonce) external returns (address) {
        // new Widget{salt: bytes32(0)}()
        /* new Widget{salt: bytes32(0)}() */
        string memory note = "new Widget{salt: bytes32(0)}()";
        return address(new Widget{salt: keccak256(abi.encodePacked(nonce))}());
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
        return address(new Widget{salt: bytes32(0)}());
    }
}
"""
    assert _scan(tmp_path, source) == []
