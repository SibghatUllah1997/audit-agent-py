from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for

FULL = (
    '"EIP712Domain(string name,string version,"'
    '"uint256 chainId,address verifyingContract)"'
)
SHORT = '"EIP712Domain(string name,string version)"'


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A063"]


def test_flags_typehash_missing_chain_id_and_verifying_contract(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 public constant TYPEHASH = keccak256({SHORT});
}}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 4
    assert "missing chainId and verifyingContract" in finding.message
    assert "replayed" in finding.message
    assert "keccak256" in finding.line_text
    hint = hint_for("A063", finding.message)
    assert "chainId" in hint
    assert "verifyingContract" in hint


def test_flags_missing_only_chain_id_or_only_verifying_contract(tmp_path: Path) -> None:
    source = """
contract Mail {
    bytes32 public constant A = keccak256(
        "EIP712Domain(string name,string version,address verifyingContract)"
    );
    bytes32 public constant B = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId)"
    );
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [4, 7]
    first = findings[0].message.split(",", 1)[0]
    second = findings[1].message.split(",", 1)[0]
    assert first.endswith("missing chainId")
    assert second.endswith("missing verifyingContract")


def test_flags_concatenated_short_type_string(tmp_path: Path) -> None:
    source = """
contract Mail {
    bytes32 public constant TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,"
        "string salt)"
    );
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "chainId and verifyingContract" in findings[0].message


def test_flags_encode_of_typehash_without_chain_id_or_this(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 public constant TYPEHASH = keccak256({FULL});
    function DOMAIN_SEPARATOR() public view returns (bytes32) {{
        return keccak256(
            abi.encode(TYPEHASH, keccak256(bytes("Mail")), keccak256(bytes("one")))
        );
    }}
}}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 6
    assert "abi.encode" in findings[0].message
    assert "chainId and verifyingContract" in findings[0].message
    hint = hint_for("A063", findings[0].message)
    assert "block.chainid" in hint
    assert "address(this)" in hint


def test_flags_separator_encode_missing_address_this(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 public DOMAIN_SEPARATOR;
    constructor() {{
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(keccak256({FULL}), block.chainid)
        );
    }}
}}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    head = findings[0].message.split(",", 1)[0]
    assert head.endswith("omits verifyingContract in abi.encode")


def test_full_typehash_and_encode_are_quiet(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 public constant TYPEHASH = keccak256({FULL});
    function DOMAIN_SEPARATOR() public view returns (bytes32) {{
        return keccak256(
            abi.encode(TYPEHASH, keccak256(bytes("Mail")), block.chainid, address(this))
        );
    }}
}}
"""
    assert _scan(tmp_path, source) == []


def test_unrelated_keccak_and_permit_typehash_are_quiet(tmp_path: Path) -> None:
    source = """
contract Mail {
    bytes32 public constant PERMIT_TYPEHASH = keccak256(
        "Permit(address owner,address spender,uint256 value,uint256 nonce,uint256 deadline)"
    );
    function leaf(bytes32 a, bytes32 b) external pure returns (bytes32) {
        return keccak256(abi.encode(a, b));
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_not_a_typehash(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    function DOMAIN_SEPARATOR() public view returns (bytes32) {{
        // keccak256("EIP712Domain(string name,string version)")
        /* keccak256("EIP712Domain(string name,string version)") */
        string memory note = "keccak256(\\"EIP712Domain(string name,string version)\\")";
        return keccak256({FULL});
    }}
}}
"""
    assert _scan(tmp_path, source) == []


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 public constant TYPEHASH =
        // sibaudit:ignore-next-line
        keccak256({SHORT});
}}
"""
    assert _scan(tmp_path, source) == []
