from __future__ import annotations

from pathlib import Path

from sibaudit.rules import get_rule
from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, body: str) -> list:
    source = f"pragma solidity 0.8.20;\ncontract C {{\n{body}\n}}\n"
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A050"]


def test_flags_a_deposit_that_credits_the_amount_argument(tmp_path: Path) -> None:
    body = """
    function deposit(uint256 amount) external {
        require(token.transferFrom(msg.sender, address(this), amount), "pull");
        balances[msg.sender] += amount;
    }
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert findings[0].line_number == 5
    assert "transferFrom" in findings[0].line_text


def test_flags_safe_transfer_from_followed_by_a_mint(tmp_path: Path) -> None:
    body = """
    function stake(uint256 amount) external {
        token.safeTransferFrom(msg.sender, address(this), amount);
        _mint(msg.sender, amount);
    }
"""
    assert [f.line_number for f in _scan(tmp_path, body)] == [5]


def test_flags_a_plain_assignment_and_a_running_total(tmp_path: Path) -> None:
    body = """
    function lock(uint256 value, uint256 id) external {
        token.transferFrom(msg.sender, address(this), value);
        locked[id] = value;
    }
    function topUp(uint256 value) external {
        token.transferFrom(msg.sender, address(this), value);
        total = total + value;
    }
"""
    assert [f.line_number for f in _scan(tmp_path, body)] == [5, 9]


def test_flags_a_multi_line_call_on_its_first_line(tmp_path: Path) -> None:
    body = """
    function deposit(uint256 amount) external {
        token.transferFrom(
            msg.sender,
            address(this),
            amount
        );
        balances[msg.sender] += amount;
    }
"""
    assert [f.line_number for f in _scan(tmp_path, body)] == [5]


def test_quiet_when_the_balance_is_measured(tmp_path: Path) -> None:
    body = """
    function deposit(uint256 amount) external {
        uint256 before = token.balanceOf(address(this));
        require(token.transferFrom(msg.sender, address(this), amount), "pull");
        uint256 received = token.balanceOf(address(this)) - before;
        balances[msg.sender] += received;
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_when_the_amount_is_not_a_parameter(tmp_path: Path) -> None:
    body = """
    function depositAll() external {
        uint256 amount = balances[msg.sender];
        token.transferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }
    function fixedDeposit() external {
        token.transferFrom(msg.sender, address(this), DEPOSIT_SIZE);
        balances[msg.sender] += DEPOSIT_SIZE;
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_when_the_amount_is_an_expression(tmp_path: Path) -> None:
    body = """
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount * 2);
        balances[msg.sender] += amount;
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_when_tokens_go_out_or_nothing_is_credited(tmp_path: Path) -> None:
    body = """
    function pay(address to, uint256 amount) external {
        token.transferFrom(msg.sender, to, amount);
        paid[to] += amount;
    }
    function pullOnly(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        emit Pulled(msg.sender);
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_when_the_credit_comes_before_the_transfer(tmp_path: Path) -> None:
    body = """
    function deposit(uint256 amount) external {
        require(amount > 0);
        pending[msg.sender] += amount;
        token.transferFrom(msg.sender, address(this), amount);
    }
"""
    assert _scan(tmp_path, body) == []


def test_comments_and_ignore_directive_are_respected(tmp_path: Path) -> None:
    body = """
    function a(uint256 amount) external {
        // token.transferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }
    function b(uint256 amount) external {
        // sibaudit:ignore-next-line
        token.transferFrom(msg.sender, address(this), amount);
        balances[msg.sender] += amount;
    }
"""
    assert _scan(tmp_path, body) == []


def test_catalog_entry_and_fix_hint() -> None:
    rule = get_rule("A050")
    assert rule.severity == "MEDIUM"
    assert "fee" in rule.rationale
    assert "before and after" in hint_for("A050")
