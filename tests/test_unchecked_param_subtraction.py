from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, body: str) -> list:
    source = f"pragma solidity 0.8.20;\ncontract C {{\n{body}\n}}\n"
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A047"]


def test_flags_param_subtracted_in_unchecked_block(tmp_path: Path) -> None:
    body = """
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        unchecked {
            balances[msg.sender] = balances[msg.sender] - amount;
        }
    }
"""
    findings = _scan(tmp_path, body)
    assert len(findings) == 1
    assert findings[0].severity == "MEDIUM"
    assert '"amount"' in findings[0].message
    assert "balances[msg.sender] - amount" in findings[0].line_text


def test_flags_minus_assign(tmp_path: Path) -> None:
    body = """
    uint256 public total;
    function burn(uint128 shares) external {
        unchecked {
            total -= shares;
        }
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_quiet_when_require_bounds_the_param_first(tmp_path: Path) -> None:
    body = """
    mapping(address => uint256) public balances;
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "balance");
        unchecked {
            balances[msg.sender] -= amount;
        }
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_when_if_bounds_the_param_first(tmp_path: Path) -> None:
    body = """
    uint256 public total;
    function burn(uint256 amount) external {
        if (amount > total) revert();
        unchecked {
            total = total - amount;
        }
    }
"""
    assert _scan(tmp_path, body) == []


def test_flags_when_the_bound_check_comes_after(tmp_path: Path) -> None:
    body = """
    uint256 public total;
    function burn(uint256 amount) external {
        unchecked {
            total = total - amount;
        }
        require(total < type(uint256).max && amount < total + amount + 1, "late");
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_quiet_outside_unchecked_and_for_non_params(tmp_path: Path) -> None:
    body = """
    uint256 public total;
    uint256 public fee;
    function a(uint256 amount) external {
        total = total - amount;
    }
    function b() external {
        unchecked {
            total = total - fee;
        }
    }
    function c(uint256 n) external {
        unchecked {
            n--;
        }
    }
"""
    assert _scan(tmp_path, body) == []


def test_quiet_when_the_param_is_the_left_side_only(tmp_path: Path) -> None:
    body = """
    uint256 public fee;
    function a(uint256 amount) external {
        unchecked {
            fee = amount - fee;
        }
    }
"""
    # amount is not subtracted here; fee is.
    assert _scan(tmp_path, body) == []


def test_ignore_directive_and_hint(tmp_path: Path) -> None:
    body = """
    uint256 public total;
    function burn(uint256 amount) external {
        unchecked {
            // sibaudit:ignore-next-line
            total = total - amount;
        }
    }
"""
    assert _scan(tmp_path, body) == []
    assert hint_for("A047")


def test_quiet_for_internal_functions_is_not_special_cased(tmp_path: Path) -> None:
    # The rule follows the subtraction, not who can call the function, so an
    # internal helper that subtracts its own argument is flagged the same way.
    body = """
    uint256 public total;
    function _burn(uint256 amount) internal {
        unchecked {
            total = total - amount;
        }
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_reports_each_line_once(tmp_path: Path) -> None:
    body = """
    uint256 public total;
    function churn(uint256 amount) external {
        unchecked {
            total = total - amount - amount;
        }
    }
"""
    assert len(_scan(tmp_path, body)) == 1


def test_commented_subtraction_is_ignored(tmp_path: Path) -> None:
    body = """
    uint256 public total;
    function burn(uint256 amount) external {
        unchecked {
            // total = total - amount;
        }
    }
"""
    assert _scan(tmp_path, body) == []


def test_bound_check_on_another_name_does_not_count(tmp_path: Path) -> None:
    body = """
    uint256 public total;
    function burn(uint256 amount, uint256 fee) external {
        require(fee < 100, "fee");
        unchecked {
            total = total - amount;
        }
    }
"""
    assert len(_scan(tmp_path, body)) == 1

