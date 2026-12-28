from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, body: str) -> list:
    source = "pragma solidity 0.8.20;\ncontract C {\n" + body + "\n}\n"
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A076"]


def _scan_statements(tmp_path: Path, statements: str) -> list:
    return _scan(tmp_path, "function f(uint256 amount) external {\n" + statements + "\n}")


def test_flags_eth_balance_in_require(tmp_path: Path) -> None:
    findings = _scan_statements(tmp_path, 'require(address(this).balance == goal, "goal");')
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "MEDIUM"
    assert finding.line_number == 4
    assert '"=="' in finding.message
    assert "donate" in finding.message
    assert ">=" in hint_for("A076", finding.message)


@pytest.mark.parametrize(
    "statements",
    [
        "if (token.balanceOf(address(this)) != reserve) revert Bad();",
        "require(reserve == IERC20(address(token)).balanceOf(address(this)));",
        "require(tokens[0].balanceOf(address(this)) == reserve);",
        "require(items.balanceOf(address(this), 7) == amount);",
        "require(token.balanceOf(address(this)) - fees == reserve);",
        "require(open && address(this).balance == goal);",
        "bool full = address(this).balance == goal;",
        "assert(uint128(address(this).balance) == goal);",
        "uint256 held = token.balanceOf(address(this));\nrequire(held == reserve);",
        "uint256 held = address(this).balance;\nuint256 net = held - fees;\n"
        "if (net == goal) done = true;",
        "require(\n    address(this).balance\n        == goal\n);",
    ],
)
def test_flags_direct_and_local_balance(tmp_path: Path, statements: str) -> None:
    assert len(_scan_statements(tmp_path, statements)) == 1


@pytest.mark.parametrize(
    "statements",
    [
        # Inequalities survive a donation.
        "require(address(this).balance >= goal);",
        "require(token.balanceOf(address(this)) <= cap);",
        # Zero is an emptiness test.
        "if (address(this).balance == 0) return;",
        "require(token.balanceOf(address(this)) != uint256(0));",
        # Before/after in one function.
        "uint256 a = token.balanceOf(address(this));\n_pull(amount);\n"
        "require(token.balanceOf(address(this)) == a + amount);",
        "uint256 a = token.balanceOf(address(this));\n_pull(amount);\n"
        "require(token.balanceOf(address(this)) - a == amount);",
        "uint256 a = token.balanceOf(address(this));\n_pull(amount);\n"
        "uint256 got = token.balanceOf(address(this)) - a;\nrequire(got == amount);",
        "require(token.balanceOf(address(this)) == balanceBefore + amount);",
        # The name no longer holds the balance.
        "uint256 held = address(this).balance;\nheld = amount;\nrequire(held == goal);",
        # The compared value is a call result, not the balance.
        "bool ok = token.transfer(to, token.balanceOf(address(this)));\nrequire(ok == true);",
        "require(token.transfer(to, address(this).balance) == true);",
        # Somebody else's balance.
        "require(token.balanceOf(msg.sender) == amount);",
        "require(msg.sender.balance == amount);",
        # Tracked accounting.
        "require(totalDeposits == goal);",
        # Comments, strings and an explicit ignore.
        "// address(this).balance == goal",
        'emit Note("address(this).balance == goal");',
        "// sibaudit:ignore-next-line\nrequire(address(this).balance == goal);",
    ],
)
def test_safe_comparisons_are_quiet(tmp_path: Path, statements: str) -> None:
    assert _scan_statements(tmp_path, statements) == []


def test_flags_modifier_and_constructor_but_not_a_modifier_snapshot(tmp_path: Path) -> None:
    findings = _scan(
        tmp_path,
        """
    constructor() payable {
        require(address(this).balance == 1 ether);
    }
    modifier funded() {
        require(address(this).balance == goal);
        _;
    }
    modifier unchanged() {
        uint256 held = address(this).balance;
        _;
        require(address(this).balance == held);
    }
""",
    )
    assert [f.line_number for f in findings] == [5, 8]


def test_local_in_another_function_does_not_leak(tmp_path: Path) -> None:
    body = """
    function a() external { uint256 held = address(this).balance; emit Held(held); }
    function b(uint256 held) external { require(held == goal); }
"""
    assert _scan(tmp_path, body) == []


def test_two_checks_on_one_line_report_once(tmp_path: Path) -> None:
    line = "require(address(this).balance == goal && token.balanceOf(address(this)) == cap);"
    assert len(_scan_statements(tmp_path, line)) == 1


def test_explain_and_list_rules_include_a076() -> None:
    from sibaudit.rules import format_explain, format_rule_list, get_rule

    rule = get_rule("A076")
    assert rule is not None
    assert format_explain(rule).startswith("A076 (MEDIUM):")
    assert "A076  MEDIUM" in format_rule_list()
