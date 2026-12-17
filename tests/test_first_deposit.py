from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity ^0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A057"]


def test_flags_if_block_assigning_assets(tmp_path: Path) -> None:
    source = """
contract Vault {
    function deposit(uint256 assets, address receiver) public returns (uint256 shares) {
        if (totalSupply() == 0) {
            shares = assets;
        } else {
            shares = (assets * totalSupply()) / totalAssets();
        }
        _mint(receiver, shares);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    assert findings[0].line_number == 6
    assert findings[0].severity == "HIGH"
    assert "inflation attack" in findings[0].message
    assert "shares = assets;" in findings[0].line_text


def test_flags_early_return_of_assets(tmp_path: Path) -> None:
    source = """
contract Vault {
    function previewDeposit(uint256 assets) public view returns (uint256) {
        if (totalSupply() == 0)
            return assets;
        return (assets * totalSupply()) / totalAssets();
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [6]


def test_flags_ternary_and_supply_alias(tmp_path: Path) -> None:
    source = """
contract Vault {
    function convertToShares(uint256 assets) public view returns (uint256) {
        uint256 supply = totalSupply();
        return supply == 0 ? assets : assets.mulDiv(supply, totalAssets());
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [6]


def test_flags_else_branch_when_supply_is_not_zero_is_checked(tmp_path: Path) -> None:
    source = """
contract Vault {
    function convertToShares(uint256 assets) public view returns (uint256 shares) {
        if (totalSupply() > 0) {
            shares = (assets * totalSupply()) / totalAssets();
        } else {
            shares = assets;
        }
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [8]


def test_flags_zero_on_the_left_and_parens(tmp_path: Path) -> None:
    source = """
contract Vault {
    function _convertToShares(uint256 assets) internal view returns (uint256) {
        if (0 == totalSupply()) {
            return (assets);
        }
        return (assets * totalSupply()) / totalAssets();
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [6]


def test_flags_other_parameter_names(tmp_path: Path) -> None:
    source = """
contract Vault {
    function deposit(uint256 amount, address to) external returns (uint256 sharesOut) {
        if (totalSupply() == 0) {
            sharesOut = amount;
        }
        _mint(to, sharesOut);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert [f.line_number for f in findings] == [6]


def test_virtual_offset_formula_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets.mulDiv(totalSupply() + 10 ** _decimalsOffset(), totalAssets() + 1);
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_dead_shares_on_first_deposit_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    function deposit(uint256 assets, address receiver) public returns (uint256 shares) {
        if (totalSupply() == 0) {
            shares = assets - 1000;
            _mint(address(0), 1000);
        } else {
            shares = (assets * totalSupply()) / totalAssets();
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_first_deposit_minting_dead_shares_with_same_amount_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    function deposit(uint256 assets, address receiver) public returns (uint256 shares) {
        if (totalSupply() == 0) {
            shares = assets;
            _mint(address(0xdead), 1000);
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_scaled_first_deposit_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    function deposit(uint256 assets, address receiver) public returns (uint256 shares) {
        if (totalSupply() == 0) {
            shares = assets * 1000;
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_returning_zero_or_constant_is_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    function previewDeposit(uint256 assets) public view returns (uint256) {
        if (totalSupply() == 0) return 0;
        return (assets * totalSupply()) / totalAssets();
    }

    function previewMint(uint256 assets) public view returns (uint256) {
        if (totalSupply() == 0) {
            return INITIAL_SHARES;
        }
        return assets;
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_non_vault_supply_check_is_quiet(tmp_path: Path) -> None:
    source = """
contract Token {
    function cap(uint256 amount) external view returns (uint256) {
        if (totalSupply() == 0) {
            return amount;
        }
        return totalSupply();
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_and_strings_are_quiet(tmp_path: Path) -> None:
    source = """
contract Vault {
    function previewDeposit(uint256 assets) public view returns (uint256) {
        // if (totalSupply() == 0) return assets;
        /* if (totalSupply() == 0) { shares = assets; } */
        string memory note = "if (totalSupply() == 0) return assets;";
        return (assets * totalSupply()) / totalAssets();
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Vault {
    function previewDeposit(uint256 assets) public view returns (uint256) {
        if (totalSupply() == 0)
            // sibaudit:ignore-next-line
            return assets;
        return (assets * totalSupply()) / totalAssets();
    }
}
"""
    assert _scan(tmp_path, source) == []
