from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_paths


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity ^0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A055"]


def test_flags_delete_of_mapping_state_var(tmp_path: Path) -> None:
    source = (
        "contract Ledger {\n"
        "    mapping(address => uint256) public balances;\n"
        "    function clearAll() external {\n"
        "        delete balances;\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 5
    assert findings[0].severity == "MEDIUM"
    assert "mapping" in findings[0].message
    assert "delete balances" in findings[0].line_text


def test_flags_nested_mapping_after_one_key(tmp_path: Path) -> None:
    source = (
        "contract Nested {\n"
        "    mapping(address => mapping(uint256 => uint256)) public values;\n"
        "    function clearUser(address user) external {\n"
        "        delete values[user];\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "delete values[user]" in findings[0].line_text


def test_flags_mapping_field_and_storage_ref(tmp_path: Path) -> None:
    source = (
        "contract Registry {\n"
        "    struct Account {\n"
        "        uint256 balance;\n"
        "        mapping(address => bool) approved;\n"
        "    }\n"
        "    mapping(address => Account) public accounts;\n"
        "    function revoke(address user) external {\n"
        "        Account storage account = accounts[user];\n"
        "        delete account.approved;\n"
        "        delete accounts[user].approved;\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [10, 11]


def test_flags_mapping_function_parameter(tmp_path: Path) -> None:
    source = (
        "contract Helper {\n"
        "    function wipe(mapping(address => uint256) storage balances) internal {\n"
        "        delete balances;\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 4


def test_flags_multiline_delete(tmp_path: Path) -> None:
    source = (
        "contract Ledger {\n"
        "    mapping(address => uint256) public balances;\n"
        "    function clearAll() external {\n"
        "        delete\n"
        "            balances;\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 5


@pytest.mark.parametrize(
    "body",
    [
        "        delete balances[user];\n",
        "        delete values[user][id];\n",
        "        delete account.approved[op];\n",
        "        delete amount;\n",
        "        // delete balances;\n",
        "        string memory s = \"delete balances\";\n",
        "        // sibaudit:ignore-next-line\n        delete balances;\n",
    ],
)
def test_allows_key_deletes_scalars_comments_and_ignore(tmp_path: Path, body: str) -> None:
    source = (
        "contract Ledger {\n"
        "    mapping(address => uint256) public balances;\n"
        "    mapping(address => mapping(uint256 => uint256)) public values;\n"
        "    struct Account {\n"
        "        uint256 balance;\n"
        "        mapping(address => bool) approved;\n"
        "    }\n"
        "    mapping(address => Account) public accounts;\n"
        "    function clearOne(address user, uint256 id, address op, uint256 amount) external {\n"
        "        Account storage account = accounts[user];\n"
        f"{body}"
        "    }\n"
        "}\n"
    )
    assert not _scan(tmp_path, source)


def test_delete_of_struct_value_is_not_this_rule(tmp_path: Path) -> None:
    source = (
        "contract Registry {\n"
        "    struct Account {\n"
        "        uint256 balance;\n"
        "        mapping(address => bool) approved;\n"
        "    }\n"
        "    mapping(address => Account) public accounts;\n"
        "    function close(address user) external {\n"
        "        delete accounts[user];\n"
        "    }\n"
        "}\n"
    )
    assert not _scan(tmp_path, source)
