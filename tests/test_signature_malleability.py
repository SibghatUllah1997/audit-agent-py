from __future__ import annotations

from pathlib import Path

from sibaudit.rules import get_rule
from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A074"]


def test_flags_guard_keyed_by_hashed_signature_bytes(tmp_path: Path) -> None:
    source = """
contract Claim {
    mapping(bytes32 => bool) public used;
    function claim(bytes32 digest, uint8 v, bytes32 r, bytes32 s, bytes calldata signature)
        external
    {
        bytes32 key = keccak256(signature);
        require(!used[key], "used");
        used[key] = true;
        address signer = ecrecover(digest, v, r, s);
        require(signer != address(0), "bad sig");
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "MEDIUM"
    assert finding.line_number == 8
    assert '"claim"' in finding.message
    assert "keccak256(signature)" in finding.line_text
    hint = hint_for("A074", finding.message)
    assert "n / 2" in hint


def test_flags_direct_signature_key_and_packed_r_s_v(tmp_path: Path) -> None:
    source = """
contract Claim {
    mapping(bytes => bool) public usedSig;
    mapping(bytes32 => bool) public used;
    function a(bytes32 digest, uint8 v, bytes32 r, bytes32 s, bytes calldata sig) external {
        require(!usedSig[sig], "used");
        usedSig[sig] = true;
        require(ecrecover(digest, v, r, s) != address(0), "bad");
    }
    function b(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external {
        require(!used[keccak256(abi.encodePacked(r, s, v))], "used");
        used[keccak256(abi.encodePacked(r, s, v))] = true;
        require(ecrecover(digest, v, r, s) != address(0), "bad");
    }
    function c(bytes32 digest, uint8 v, bytes32 r, bytes32 s, bytes memory signature)
        external
    {
        used[keccak256(abi.encodePacked(signature))] = true;
        require(ecrecover(digest, v, r, s) != address(0), "bad");
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 3


def test_flags_when_ecrecover_is_in_a_helper(tmp_path: Path) -> None:
    source = """
contract Claim {
    mapping(bytes32 => bool) public used;
    function claim(bytes32 digest, uint8 v, bytes32 r, bytes32 s, bytes calldata signature)
        external
        returns (address)
    {
        used[keccak256(signature)] = true;
        return _recover(digest, v, r, s);
    }
    function _recover(bytes32 digest, uint8 v, bytes32 r, bytes32 s)
        internal
        pure
        returns (address)
    {
        return ecrecover(digest, v, r, s);
    }
}
"""
    assert len(_scan(tmp_path, source)) == 1


def test_low_s_check_is_quiet(tmp_path: Path) -> None:
    source = """
contract Claim {
    bytes32 private constant HALF_CURVE_ORDER =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;
    mapping(bytes32 => bool) public used;
    function a(bytes32 digest, uint8 v, bytes32 r, bytes32 s, bytes calldata signature)
        external
    {
        require(uint256(s) <= uint256(HALF_CURVE_ORDER), "high s");
        used[keccak256(signature)] = true;
        require(ecrecover(digest, v, r, s) != address(0), "bad");
    }
    function b(bytes32 digest, uint8 v, bytes32 r, bytes32 s, bytes calldata signature)
        external
    {
        require(
            uint256(s) <= 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0,
            "high s"
        );
        used[keccak256(signature)] = true;
        require(ecrecover(digest, v, r, s) != address(0), "bad");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_guard_keyed_by_digest_or_without_ecrecover_is_quiet(tmp_path: Path) -> None:
    source = """
contract Claim {
    mapping(bytes32 => bool) public used;
    mapping(bytes32 => bool) public seen;
    function a(bytes32 digest, uint8 v, bytes32 r, bytes32 s, bytes calldata signature)
        external
    {
        require(!used[digest], "used");
        used[digest] = true;
        require(ecrecover(digest, v, r, s) != address(0), "bad");
        signature;
    }
    function b(bytes calldata signature) external {
        seen[keccak256(signature)] = true;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_strings_and_ignore_are_quiet(tmp_path: Path) -> None:
    source = """
contract Claim {
    mapping(bytes32 => bool) public used;
    function a(bytes32 digest, uint8 v, bytes32 r, bytes32 s, bytes calldata signature)
        external
    {
        // used[keccak256(signature)] = true;
        string memory note = "used[keccak256(signature)]";
        used[digest] = true;
        require(ecrecover(digest, v, r, s) != address(0), note);
    }
    // sibaudit:ignore-next-line
    function b(bytes32 digest, uint8 v, bytes32 r, bytes32 s, bytes calldata signature)
        external
    {
        used[keccak256(signature)] = true;
        require(ecrecover(digest, v, r, s) != address(0), "bad");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_explain_includes_a074() -> None:
    rule = get_rule("A074")
    assert rule is not None
    assert rule.severity == "MEDIUM"
    assert "n - s" in rule.rationale
