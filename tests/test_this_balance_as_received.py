from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A069"]


def test_flags_credit_of_this_balance_in_payable_deposit(tmp_path: Path) -> None:
    source = """
contract Vault {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        credit[msg.sender] += address(this).balance;
    }
    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 6
    assert "address(this).balance" in finding.message
    assert "donation" in finding.message
    assert "msg.value" in finding.message
    assert "credit[msg.sender] += address(this).balance" in finding.line_text
    hint = hint_for("A069", finding.message)
    assert "msg.value" in hint


def test_flags_this_balance_receive_fallback_and_assignment(tmp_path: Path) -> None:
    source = """
contract Vault {
    uint256 public total;
    mapping(address => uint256) public credit;
    receive() external payable {
        credit[msg.sender] += this.balance;
    }
    fallback() external payable {
        total = address(this).balance;
    }
    constructor() payable {
        total = address(this).balance;
    }
    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    texts = [f.line_text for f in findings]
    assert len(findings) == 3
    assert any("this.balance" in t for t in texts)
    assert any("total = address(this).balance" in t for t in texts)


def test_flags_multiline_balance_read(tmp_path: Path) -> None:
    source = """
contract Vault {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        credit[msg.sender] += address(this)
            .balance;
    }
    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 6
    assert "address(this)" in findings[0].line_text


def test_msg_value_credit_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        credit[msg.sender] += msg.value;
    }
    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_balance_delta_and_relational_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        uint256 received = address(this).balance - msg.value;
        credit[msg.sender] += msg.value;
        require(address(this).balance >= received);
        if (address(this).balance < 1) revert();
    }
    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_sweep_of_this_balance_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    address public immutable owner;
    constructor() payable {
        owner = msg.sender;
    }
    function dump() external payable {
        (bool ok, ) = payable(owner).call{value: address(this).balance}("");
        require(ok);
    }
    function dumpTransfer() external payable {
        payable(owner).transfer(address(this).balance);
    }
    function dumpSend() external payable {
        payable(owner).send(address(this).balance);
    }
    function dumpOld() external payable {
        (bool ok, ) = payable(owner).call.value(address(this).balance)("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_non_payable_and_view_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    uint256 public cached;
    function sync() external {
        cached = address(this).balance;
    }
    function peek() external view returns (uint256) {
        return address(this).balance;
    }
    function withdraw() external {
        (bool ok, ) = msg.sender.call{value: address(this).balance}("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_not_a_credit(tmp_path: Path) -> None:
    source = """
contract Vault {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        // credit[msg.sender] += address(this).balance;
        /* this.balance */
        string memory note = "address(this).balance";
        credit[msg.sender] += address(this).balance;
    }
    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert "credit[msg.sender] += address(this).balance" in findings[0].line_text


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Vault {
    mapping(address => uint256) public credit;
    function deposit() external payable {
        // sibaudit:ignore-next-line
        credit[msg.sender] += address(this).balance;
    }
    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok);
    }
}
"""
    assert _scan(tmp_path, source) == []
