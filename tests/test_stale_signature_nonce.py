from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A065"]


def test_flags_ecrecover_that_reads_nonce_without_increment(tmp_path: Path) -> None:
    source = """
contract Permit {
    mapping(address => uint256) public nonces;
    function permit(
        address owner,
        uint256 value,
        uint256 deadline,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        bytes32 digest = keccak256(
            abi.encode(block.chainid, owner, value, nonces[owner], deadline)
        );
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0) && signer == owner, "bad sig");
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 16
    assert '"permit"' in finding.message
    assert "never increments" in finding.message
    assert "ecrecover(digest, v, r, s)" in finding.line_text
    hint = hint_for("A065", finding.message)
    assert "nonce" in hint.lower()
    assert "increment" in hint.lower() or "used" in hint.lower()


def test_flags_library_recover_with_underscore_nonces(tmp_path: Path) -> None:
    source = """
library ECDSA {
    function recover(bytes32 digest, bytes memory sig) internal pure returns (address) {
        return address(0);
    }
}
contract Permit {
    using ECDSA for bytes32;
    mapping(address => uint256) internal _nonces;
    function redeem(address owner, uint256 deadline, bytes calldata sig) external {
        bytes32 digest = keccak256(abi.encode(owner, _nonces[owner], deadline));
        address signer = digest.recover(sig);
        require(signer == owner, "bad sig");
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "recover(sig)" in findings[0].line_text
    assert '"redeem"' in findings[0].message


def test_postfix_increment_is_quiet(tmp_path: Path) -> None:
    source = """
contract Permit {
    mapping(address => uint256) public nonces;
    function permit(address owner, uint8 v, bytes32 r, bytes32 s) external {
        uint256 nonce = nonces[owner]++;
        bytes32 digest = keccak256(abi.encode(block.chainid, owner, nonce));
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0) && signer == owner, "bad sig");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_prefix_increment_and_plus_equals_are_quiet(tmp_path: Path) -> None:
    source = """
contract A {
    mapping(address => uint256) public nonces;
    function a(address owner, uint8 v, bytes32 r, bytes32 s) external {
        ++nonces[owner];
        bytes32 digest = keccak256(abi.encode(owner, nonces[owner]));
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad");
    }
}
contract B {
    mapping(address => uint256) public nonces;
    function b(address owner, uint8 v, bytes32 r, bytes32 s) external {
        nonces[owner] += 1;
        bytes32 digest = keccak256(abi.encode(owner, nonces[owner]));
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad");
    }
}
contract C {
    mapping(address => uint256) public nonces;
    function c(address owner, uint8 v, bytes32 r, bytes32 s) external {
        uint256 nonce = nonces[owner];
        nonces[owner] = nonce + 1;
        bytes32 digest = keccak256(abi.encode(owner, nonce));
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_use_nonce_and_used_bitmap_are_quiet(tmp_path: Path) -> None:
    source = """
contract A {
    mapping(address => uint256) public nonces;
    function a(address owner, uint8 v, bytes32 r, bytes32 s) external {
        uint256 nonce = _useNonce(owner);
        bytes32 digest = keccak256(abi.encode(owner, nonce));
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad");
    }
    function _useNonce(address owner) internal returns (uint256) {
        return nonces[owner]++;
    }
}
contract B {
    mapping(bytes32 => bool) public used;
    function b(address owner, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(owner));
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0), "bad");
        used[digest] = true;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_increment_in_caller_is_quiet(tmp_path: Path) -> None:
    source = """
contract Permit {
    mapping(address => uint256) public nonces;
    function permit(address owner, uint8 v, bytes32 r, bytes32 s) external {
        uint256 nonce = nonces[owner]++;
        bytes32 digest = keccak256(abi.encode(owner, nonce));
        _check(digest, owner, v, r, s);
    }
    function _check(bytes32 digest, address owner, uint8 v, bytes32 r, bytes32 s) internal {
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0) && signer == owner, "bad sig");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_view_recover_is_quiet(tmp_path: Path) -> None:
    source = """
contract Permit {
    mapping(address => uint256) public nonces;
    function peek(address owner, uint8 v, bytes32 r, bytes32 s) external view returns (address) {
        bytes32 digest = keccak256(abi.encode(owner, nonces[owner]));
        return ecrecover(digest, v, r, s);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_is_valid_signature_helper_is_quiet(tmp_path: Path) -> None:
    source = """
contract Permit {
    mapping(address => uint256) public nonces;
    function isValidSignature(bytes32 digest, bytes calldata sig) external view returns (bytes4) {
        digest;
        sig;
        return 0x1626ba7e;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_no_nonce_mapping_is_quiet(tmp_path: Path) -> None:
    source = """
contract Voucher {
    function redeem(uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(msg.sender, amount));
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0), "bad");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_not_a_nonce_read(tmp_path: Path) -> None:
    source = """
contract Permit {
    function permit(address owner, uint8 v, bytes32 r, bytes32 s) external {
        // nonces[owner]
        /* nonces[owner]++ */
        string memory note = "nonces[owner]";
        bytes32 digest = keccak256(abi.encode(owner));
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Permit {
    mapping(address => uint256) public nonces;
    function permit(address owner, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encode(owner, nonces[owner]));
        // sibaudit:ignore-next-line
        address signer = ecrecover(digest, v, r, s);
        require(signer == owner, "bad");
    }
}
"""
    assert _scan(tmp_path, source) == []
