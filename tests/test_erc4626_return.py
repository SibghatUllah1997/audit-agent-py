from __future__ import annotations

from pathlib import Path

from sibaudit.scanner import scan_paths

IFACE = (
    "interface IERC4626 {\n"
    "    function deposit(uint256 assets, address receiver) external returns (uint256 shares);\n"
    "    function mint(uint256 shares, address receiver) external returns (uint256 assets);\n"
    "    function withdraw(\n"
    "        uint256 assets,\n"
    "        address receiver,\n"
    "        address owner\n"
    "    ) external returns (uint256 shares);\n"
    "    function redeem(\n"
    "        uint256 shares,\n"
    "        address receiver,\n"
    "        address owner\n"
    "    ) external returns (uint256 assets);\n"
    "}\n"
)


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text(source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A041"]


def _contract(body: str) -> str:
    return f"pragma solidity 0.8.20;\n{IFACE}contract C {{\n{body}\n}}\n"


def test_flags_bare_deposit_on_typed_state_var(tmp_path: Path) -> None:
    body = (
        "IERC4626 public vault;\n"
        "function enter(uint256 assets) external {\n"
        "    vault.deposit(assets, msg.sender);\n"
        "}\n"
    )
    findings = _scan(tmp_path, _contract(body))
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert "deposit()" in findings[0].message
    assert "vault.deposit(assets, msg.sender)" in findings[0].line_text


def test_flags_cast_mint_and_withdraw_and_redeem(tmp_path: Path) -> None:
    body = (
        "function leave(address v, uint256 n) external {\n"
        "    IERC4626(v).mint(n, msg.sender);\n"
        "    IERC4626(v).withdraw(n, msg.sender, msg.sender);\n"
        "    IERC4626(v).redeem(n, msg.sender, msg.sender);\n"
        "}\n"
    )
    findings = _scan(tmp_path, _contract(body))
    methods = {f.message.split()[1] for f in findings}
    assert methods == {"mint()", "withdraw()", "redeem()"}


def test_flags_assigned_deposit_never_compared(tmp_path: Path) -> None:
    body = (
        "IERC4626 public vault;\n"
        "mapping(address => uint256) public credit;\n"
        "function enter(uint256 assets) external {\n"
        "    uint256 shares = vault.deposit(assets, msg.sender);\n"
        "    credit[msg.sender] += shares;\n"
        "}\n"
    )
    findings = _scan(tmp_path, _contract(body))
    assert len(findings) == 1
    assert "deposit()" in findings[0].message


def test_flags_deposit_added_into_credit(tmp_path: Path) -> None:
    body = (
        "IERC4626 public vault;\n"
        "mapping(address => uint256) public credit;\n"
        "function enter(uint256 assets) external {\n"
        "    credit[msg.sender] += vault.deposit(assets, msg.sender);\n"
        "}\n"
    )
    findings = _scan(tmp_path, _contract(body))
    assert len(findings) == 1


def test_flags_require_nonzero_as_not_a_min_check(tmp_path: Path) -> None:
    body = (
        "IERC4626 public vault;\n"
        "function enter(uint256 assets) external {\n"
        "    uint256 shares = vault.deposit(assets, msg.sender);\n"
        "    require(shares != 0);\n"
        "}\n"
    )
    findings = _scan(tmp_path, _contract(body))
    assert len(findings) == 1


def test_require_minimum_is_clean(tmp_path: Path) -> None:
    body = (
        "IERC4626 public vault;\n"
        "function enter(uint256 assets, uint256 minShares) external {\n"
        "    uint256 shares = vault.deposit(assets, msg.sender);\n"
        "    require(shares >= minShares);\n"
        "}\n"
    )
    assert not _scan(tmp_path, _contract(body))


def test_inline_min_check_is_clean(tmp_path: Path) -> None:
    body = (
        "IERC4626 public vault;\n"
        "function enter(uint256 assets, uint256 minShares) external {\n"
        "    require(vault.deposit(assets, msg.sender) >= minShares);\n"
        "}\n"
    )
    assert not _scan(tmp_path, _contract(body))


def test_returned_shares_are_clean(tmp_path: Path) -> None:
    body = (
        "IERC4626 public vault;\n"
        "function enter(uint256 assets) external returns (uint256) {\n"
        "    uint256 shares = vault.deposit(assets, msg.sender);\n"
        "    return shares;\n"
        "}\n"
    )
    assert not _scan(tmp_path, _contract(body))


def test_untyped_deposit_is_not_flagged(tmp_path: Path) -> None:
    body = (
        "Vault public vault;\n"
        "function enter(uint256 assets) external {\n"
        "    vault.deposit(assets, msg.sender);\n"
        "}\n"
    )
    assert not _scan(tmp_path, _contract(body))


def test_wrong_arg_count_is_not_flagged(tmp_path: Path) -> None:
    body = (
        "IERC4626 public vault;\n"
        "function enter(uint256 assets) external {\n"
        "    vault.deposit(assets);\n"
        "}\n"
    )
    assert not _scan(tmp_path, _contract(body))
