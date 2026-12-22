from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for

TYPEHASH = (
    '"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"'
)


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A062"]


def test_flags_immutable_separator_assigned_in_constructor(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 public immutable DOMAIN_SEPARATOR;
    constructor() {{
        DOMAIN_SEPARATOR = keccak256(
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
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 4
    assert "DOMAIN_SEPARATOR is cached" in finding.message
    assert "fork" in finding.message
    assert "bytes32 public immutable DOMAIN_SEPARATOR" in finding.line_text
    hint = hint_for("A062", finding.message)
    assert "chainid" in hint.lower()
    assert "rebuild" in hint.lower() or "hash" in hint.lower()


def test_flags_constant_and_storage_initializer(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 public constant DOMAIN_SEPARATOR = keccak256({TYPEHASH});
}}
contract Other {{
    bytes32 public DOMAIN_SEPARATOR = keccak256({TYPEHASH});
}}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [4, 7]
    assert "constant" in findings[0].line_text
    assert "DOMAIN_SEPARATOR =" in findings[1].line_text


def test_flags_constructor_assignment_of_storage_separator(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 public DOMAIN_SEPARATOR;
    constructor() {{
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(keccak256({TYPEHASH}), block.chainid, address(this))
        );
    }}
}}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 6
    assert "DOMAIN_SEPARATOR =" in findings[0].line_text


def test_flags_initialize_and_cached_name_variants(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 internal _CACHED_DOMAIN_SEPARATOR;
    bytes32 private _domainSeparatorV4;
    function initialize() external {{
        _CACHED_DOMAIN_SEPARATOR = keccak256({TYPEHASH});
    }}
    function setSep() external {{
        _domainSeparatorV4 = keccak256({TYPEHASH});
    }}
}}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [7, 10]


def test_flags_eip712_prefixed_immutable_name(tmp_path: Path) -> None:
    source = """
contract Mail {
    bytes32 public immutable EIP712_DOMAIN_SEPARATOR;
    constructor() {
        EIP712_DOMAIN_SEPARATOR = bytes32(0);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "EIP712_DOMAIN_SEPARATOR" in findings[0].line_text


def test_on_the_fly_getter_is_quiet(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    function DOMAIN_SEPARATOR() public view returns (bytes32) {{
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256({TYPEHASH}),
                keccak256(bytes("Mail")),
                keccak256(bytes("one")),
                block.chainid,
                address(this)
            )
        );
        return domainSeparator;
    }}
}}
"""
    assert _scan(tmp_path, source) == []


def test_rebuild_when_chainid_changes_is_quiet(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 private immutable _CACHED_DOMAIN_SEPARATOR;
    uint256 private immutable _CACHED_CHAIN_ID;
    address private immutable _CACHED_THIS;
    constructor() {{
        _CACHED_DOMAIN_SEPARATOR = keccak256({TYPEHASH});
        _CACHED_CHAIN_ID = block.chainid;
        _CACHED_THIS = address(this);
    }}
    function _domainSeparatorV4() internal view returns (bytes32) {{
        if (address(this) == _CACHED_THIS && block.chainid == _CACHED_CHAIN_ID) {{
            return _CACHED_DOMAIN_SEPARATOR;
        }}
        return keccak256(abi.encode(keccak256({TYPEHASH}), block.chainid, address(this)));
    }}
}}
"""
    assert _scan(tmp_path, source) == []


def test_chainid_compared_to_literal_is_still_cached(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    bytes32 public immutable DOMAIN_SEPARATOR;
    constructor() {{
        require(block.chainid == 1);
        DOMAIN_SEPARATOR = keccak256({TYPEHASH});
    }}
}}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "immutable DOMAIN_SEPARATOR" in findings[0].line_text


def test_comments_and_strings_are_not_a_separator(tmp_path: Path) -> None:
    source = f"""
contract Mail {{
    function DOMAIN_SEPARATOR() public view returns (bytes32) {{
        // bytes32 public immutable DOMAIN_SEPARATOR;
        /* bytes32 public constant DOMAIN_SEPARATOR = bytes32(0); */
        string memory note = "bytes32 public immutable DOMAIN_SEPARATOR";
        return keccak256({TYPEHASH});
    }}
}}
"""
    assert _scan(tmp_path, source) == []


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Mail {
    // sibaudit:ignore-next-line
    bytes32 public immutable DOMAIN_SEPARATOR;
    constructor() {
        DOMAIN_SEPARATOR = bytes32(0);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_unrelated_bytes32_immutable_is_quiet(tmp_path: Path) -> None:
    source = """
contract Mail {
    bytes32 public immutable NAME_HASH;
    constructor() {
        NAME_HASH = keccak256(bytes("Mail"));
    }
}
"""
    assert _scan(tmp_path, source) == []
