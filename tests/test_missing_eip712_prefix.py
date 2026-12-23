from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for

TYPEHASH = (
    '"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"'
)


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A064"]


def _getter() -> str:
    return f"""
    function DOMAIN_SEPARATOR() public view returns (bytes32) {{
        return keccak256(
            abi.encode(
                keccak256({TYPEHASH}),
                keccak256(bytes("Mail")),
                keccak256(bytes("one")),
                block.chainid,
                address(this)
            )
        );
    }}
"""


def test_flags_encode_packed_separator_without_prefix(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
{_getter()}
    function digest(bytes32 structHash) public view returns (bytes32) {{
        return keccak256(abi.encodePacked(DOMAIN_SEPARATOR(), structHash));
    }}
}}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 18
    assert "\\x19\\x01" in finding.message
    assert "domain separator" in finding.message.lower()
    assert "keccak256(abi.encodePacked(DOMAIN_SEPARATOR()" in finding.line_text
    hint = hint_for("A064", finding.message)
    assert "\\x19\\x01" in hint or "hashTypedData" in hint.lower()


def test_flags_abi_encode_of_separator_and_struct_hash(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
{_getter()}
    function digest(bytes32 structHash) public view returns (bytes32) {{
        return keccak256(abi.encode(DOMAIN_SEPARATOR(), structHash));
    }}
}}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "abi.encode(DOMAIN_SEPARATOR()" in findings[0].line_text


def test_flags_storage_separator_and_personal_sign_prefix(tmp_path: Path) -> None:
    source = """
contract Mail {
    bytes32 public DOMAIN_SEPARATOR;
    function digest(bytes32 structHash) public view returns (bytes32) {
        return keccak256(
            abi.encodePacked("\\x19Ethereum Signed Message:\\n32", DOMAIN_SEPARATOR, structHash)
        );
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "keccak256(" in findings[0].line_text


def test_flags_named_separator_variants(tmp_path: Path) -> None:
    source = """
contract Mail {
    bytes32 internal _CACHED_DOMAIN_SEPARATOR;
    bytes32 private _domainSeparatorV4;
    function a(bytes32 h) public view returns (bytes32) {
        return keccak256(abi.encodePacked(_CACHED_DOMAIN_SEPARATOR, h));
    }
    function b(bytes32 h) public view returns (bytes32) {
        return keccak256(abi.encodePacked(_domainSeparatorV4, h));
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [7, 10]


def test_prefix_string_is_quiet(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
{_getter()}
    function digest(bytes32 structHash) public view returns (bytes32) {{
        return keccak256(
            abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), structHash)
        );
    }}
}}
"""
    assert _scan(tmp_path, source) == []


def test_hex_and_bytes2_prefix_are_quiet(tmp_path: Path) -> None:
    source = """
contract Mail {
    bytes32 public DOMAIN_SEPARATOR;
    function a(bytes32 h) public view returns (bytes32) {
        return keccak256(abi.encodePacked(hex"1901", DOMAIN_SEPARATOR, h));
    }
    function b(bytes32 h) public view returns (bytes32) {
        return keccak256(abi.encodePacked(bytes2(0x1901), DOMAIN_SEPARATOR, h));
    }
    function c(bytes32 h) public view returns (bytes32) {
        return keccak256(abi.encodePacked(uint16(0x1901), DOMAIN_SEPARATOR, h));
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_named_prefix_constant_is_quiet(tmp_path: Path) -> None:
    source = """
contract Mail {
    bytes2 private constant EIP712_PREFIX = 0x1901;
    bytes32 public DOMAIN_SEPARATOR;
    function digest(bytes32 h) public view returns (bytes32) {
        return keccak256(abi.encodePacked(EIP712_PREFIX, DOMAIN_SEPARATOR, h));
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_hash_typed_data_helper_is_quiet(tmp_path: Path) -> None:
    source = """
library ECDSA {
    function toTypedDataHash(bytes32 separator, bytes32 structHash)
        internal
        pure
        returns (bytes32)
    {
        return structHash;
    }
}
contract Mail {
    using ECDSA for bytes32;
    bytes32 public DOMAIN_SEPARATOR;
    function digest(bytes32 structHash) public view returns (bytes32) {
        return ECDSA.toTypedDataHash(DOMAIN_SEPARATOR, structHash);
    }
    function digestV4(bytes32 structHash) public view returns (bytes32) {
        return _hashTypedDataV4(structHash);
    }
    function _hashTypedDataV4(bytes32 structHash) internal view returns (bytes32) {
        return structHash;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_domain_separator_construction_is_quiet(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    function DOMAIN_SEPARATOR() public view returns (bytes32) {{
        return keccak256(
            abi.encode(
                keccak256({TYPEHASH}),
                keccak256(bytes("Mail")),
                keccak256(bytes("one")),
                block.chainid,
                address(this)
            )
        );
    }}
}}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_not_a_digest(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
{_getter()}
    function digest(bytes32 structHash) public view returns (bytes32) {{
        // keccak256(abi.encodePacked(DOMAIN_SEPARATOR(), structHash));
        /* keccak256(abi.encodePacked(DOMAIN_SEPARATOR(), structHash)); */
        string memory note = "keccak256(abi.encodePacked(DOMAIN_SEPARATOR(), structHash))";
        return keccak256(abi.encodePacked("\\x19\\x01", DOMAIN_SEPARATOR(), structHash));
    }}
}}
"""
    assert _scan(tmp_path, source) == []


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
{_getter()}
    function digest(bytes32 structHash) public view returns (bytes32) {{
        // sibaudit:ignore-next-line
        return keccak256(abi.encodePacked(DOMAIN_SEPARATOR(), structHash));
    }}
}}
"""
    assert _scan(tmp_path, source) == []


def test_unrelated_encode_packed_is_quiet(tmp_path: Path) -> None:
    source = """
contract Mail {
    function leaf(bytes32 a, bytes32 b) external pure returns (bytes32) {
        return keccak256(abi.encodePacked(a, b));
    }
}
"""
    assert _scan(tmp_path, source) == []
