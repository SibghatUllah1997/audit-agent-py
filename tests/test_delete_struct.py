from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_paths


def _scan(tmp_path: Path, source: str, code: str = "A056") -> list:
    (tmp_path / "C.sol").write_text("pragma solidity ^0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == code]


ACCOUNT = (
    "    struct Account {\n"
    "        uint256 balance;\n"
    "        mapping(address => bool) approved;\n"
    "    }\n"
)


def test_flags_delete_of_mapping_value_struct(tmp_path: Path) -> None:
    source = (
        "contract Registry {\n"
        f"{ACCOUNT}"
        "    mapping(address => Account) public accounts;\n"
        "    function close(address user) external {\n"
        "        delete accounts[user];\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 9
    assert findings[0].severity == "MEDIUM"
    assert "mapping members" in findings[0].message
    assert "delete accounts[user]" in findings[0].line_text


def test_flags_delete_of_struct_state_and_storage_ref(tmp_path: Path) -> None:
    source = (
        "contract Registry {\n"
        f"{ACCOUNT}"
        "    Account public treasury;\n"
        "    mapping(address => Account) public accounts;\n"
        "    function reset(address user) external {\n"
        "        delete treasury;\n"
        "        Account storage account = accounts[user];\n"
        "        delete account;\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [10, 12]


def test_flags_array_element_and_nested_struct(tmp_path: Path) -> None:
    source = (
        "contract Registry {\n"
        f"{ACCOUNT}"
        "    struct Wrapper {\n"
        "        Account inner;\n"
        "        uint256 stamp;\n"
        "    }\n"
        "    Account[] public list;\n"
        "    mapping(uint256 => Wrapper) public wraps;\n"
        "    function close(uint256 id) external {\n"
        "        delete list[id];\n"
        "        delete wraps[id];\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [14, 15]


def test_does_not_flag_delete_of_mapping_itself(tmp_path: Path) -> None:
    source = (
        "contract Ledger {\n"
        "    mapping(address => uint256) public balances;\n"
        "    function clearAll() external {\n"
        "        delete balances;\n"
        "    }\n"
        "}\n"
    )
    assert not _scan(tmp_path, source)
    a055 = _scan(tmp_path, source, code="A055")
    assert len(a055) == 1


@pytest.mark.parametrize(
    "body",
    [
        "        delete accounts[user].balance;\n",
        "        delete accounts[user].approved[op];\n",
        "        delete plain[user];\n",
        "        // delete accounts[user];\n",
        "        string memory s = \"delete accounts[user]\";\n",
        "        // sibaudit:ignore-next-line\n        delete accounts[user];\n",
    ],
)
def test_allows_scalar_fields_plain_structs_comments_and_ignore(
    tmp_path: Path, body: str
) -> None:
    source = (
        "contract Registry {\n"
        f"{ACCOUNT}"
        "    struct Plain {\n"
        "        uint256 balance;\n"
        "        address owner;\n"
        "    }\n"
        "    mapping(address => Account) public accounts;\n"
        "    mapping(address => Plain) public plain;\n"
        "    function close(address user, address op) external {\n"
        f"{body}"
        "    }\n"
        "}\n"
    )
    assert not _scan(tmp_path, source)
