from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_paths


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity ^0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A054"]


def _contract(bases: str, body: str) -> str:
    head = f"contract Points is {bases} {{\n"
    return head + "    mapping(address => uint256) public points;\n" + body + "}\n"


@pytest.mark.parametrize(
    "bases",
    [
        "ERC2771Context",
        "ERC2771ContextUpgradeable",
        "ERC2771Recipient",
        "BaseRelayRecipient",
        "Ownable, ERC2771Context",
        "ERC2771Context(address(0))",
    ],
)
def test_flags_msg_sender_under_meta_tx_base(tmp_path: Path, bases: str) -> None:
    body = "    function earn(uint256 a) external {\n        points[msg.sender] += a;\n    }\n"
    findings = _scan(tmp_path, _contract(bases, body))
    assert len(findings) == 1
    assert findings[0].line_number == 5
    assert findings[0].severity == "MEDIUM"
    assert '"Points"' in findings[0].message
    assert "_msgSender()" in findings[0].message


def test_flags_modifier_and_require_lines(tmp_path: Path) -> None:
    body = (
        "    address public owner;\n"
        "    modifier onlyOwner() {\n"
        "        require(msg.sender == owner, \"no\");\n"
        "        _;\n"
        "    }\n"
        "    function pull(uint256 a) external onlyOwner {\n"
        "        points[msg.sender] -= a;\n"
        "        emit Pulled(msg.sender, a);\n"
        "    }\n"
    )
    findings = _scan(tmp_path, _contract("ERC2771Context", body))
    assert [f.line_number for f in findings] == [6, 10, 11]


def test_same_file_parent_with_meta_tx_base_counts(tmp_path: Path) -> None:
    source = (
        "abstract contract Relayed is ERC2771Context {}\n"
        "contract Points is Relayed {\n"
        "    mapping(address => uint256) public points;\n"
        "    function earn(uint256 a) external {\n"
        "        points[msg.sender] += a;\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [6]


@pytest.mark.parametrize(
    "body",
    [
        "    function earn(uint256 a) external {\n        points[_msgSender()] += a;\n    }\n",
        "    function earn(uint256 a) external {\n        // points[msg.sender] += a;\n    }\n",
        "    function earn(uint256 a) external {\n"
        "        string memory s = \"msg.sender\";\n"
        "    }\n",
        "    function earn(uint256 a) external {\n"
        "        require(isTrustedForwarder(msg.sender), \"relay only\");\n"
        "        points[_msgSender()] += a;\n"
        "    }\n",
        "    function earn(uint256 a) external {\n"
        "        // sibaudit:ignore-next-line\n"
        "        points[msg.sender] += a;\n"
        "    }\n",
        "    function _msgSender() internal view override returns (address) {\n"
        "        if (msg.data.length >= 20) {\n"
        "            return ERC2771Context._msgSender();\n"
        "        }\n"
        "        return msg.sender;\n"
        "    }\n",
    ],
)
def test_allows_msg_sender_helper_overrides_and_forwarder_checks(
    tmp_path: Path, body: str
) -> None:
    assert not _scan(tmp_path, _contract("ERC2771Context", body))


def test_plain_contract_is_quiet(tmp_path: Path) -> None:
    body = "    function earn(uint256 a) external {\n        points[msg.sender] += a;\n    }\n"
    assert not _scan(tmp_path, _contract("Ownable", body))


def test_base_definition_itself_is_quiet(tmp_path: Path) -> None:
    source = (
        "abstract contract ERC2771Context {\n"
        "    address private immutable _forwarder;\n"
        "    function isTrustedForwarder(address f) public view returns (bool) {\n"
        "        return f == _forwarder;\n"
        "    }\n"
        "    function _senderOrSelf() internal view returns (address) {\n"
        "        return msg.sender;\n"
        "    }\n"
        "}\n"
    )
    assert not _scan(tmp_path, source)


def test_only_the_meta_tx_contract_is_reported(tmp_path: Path) -> None:
    source = (
        "contract Plain {\n"
        "    function who() external view returns (address) {\n"
        "        return msg.sender;\n"
        "    }\n"
        "}\n"
        "contract Relayed is ERC2771Context {\n"
        "    function who() external view returns (address) {\n"
        "        return msg.sender;\n"
        "    }\n"
        "}\n"
    )
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [9]
    assert '"Relayed"' in findings[0].message
