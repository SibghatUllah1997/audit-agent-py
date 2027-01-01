from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_paths


def write(tmp_dir: Path, rel: str, text: str) -> Path:
    p = tmp_dir / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_flags_unprotected_mint(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Token {
        mapping(address => uint256) public balances;
        function mint(address to, uint256 amount) external {
            balances[to] += amount;
        }
    }
    """.strip()
    file_path = write(tmp_path, "Token.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert any(f.code == "A009" and f.file_path == file_path for f in findings)


def test_does_not_flag_only_owner_mint(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Token {
        mapping(address => uint256) public balances;
        address public owner = msg.sender;
        modifier onlyOwner() {
            require(msg.sender == owner);
            _;
        }
        function mint(address to, uint256 amount) external onlyOwner {
            balances[to] += amount;
        }
    }
    """.strip()
    write(tmp_path, "OwnedToken.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert not any(f.code == "A009" for f in findings)


def test_does_not_flag_sender_require(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Token {
        address public owner;
        mapping(address => uint256) public balances;
        function mint(address to, uint256 amount) external {
            require(msg.sender == owner);
            balances[to] += amount;
        }
    }
    """.strip()
    write(tmp_path, "GuardedToken.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert not any(f.code == "A009" for f in findings)


def test_flags_unprotected_selfdestruct(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Boom {
        function explode(address payable to) external {
            selfdestruct(to);
        }
    }
    """.strip()
    file_path = write(tmp_path, "Boom.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert any(f.code == "A009" and f.file_path == file_path for f in findings)


def test_does_not_flag_private_mint(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Token {
        mapping(address => uint256) public balances;
        function mint(address to, uint256 amount) private {
            balances[to] += amount;
        }
    }
    """.strip()
    write(tmp_path, "PrivateMint.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert not any(f.code == "A009" for f in findings)


def test_does_not_flag_ordinary_public_function(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Ping {
        function ping(address target) external {
            target.call(abi.encodeWithSignature("pong()"));
        }
    }
    """.strip()
    write(tmp_path, "Ping.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert not any(f.code == "A009" for f in findings)


def test_ignore_next_line_skips_sensitive_function(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Token {
        mapping(address => uint256) public balances;
        // sibaudit:ignore-next-line
        function mint(address to, uint256 amount) external {
            balances[to] += amount;
        }
    }
    """.strip()
    write(tmp_path, "IgnoredMint.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert not any(f.code == "A009" for f in findings)


OWNED = """
    address public owner = msg.sender;
    address public next;
    mapping(address => bool) public members;
    mapping(address => uint256) public balances;
"""


def open_functions(tmp_path: Path, members: str, extra: str = "") -> list[str]:
    write(tmp_path, "C.sol", f"{extra}\ncontract C {{{OWNED}{members}\n}}\n")
    return [
        f.line_text.split("function ")[1].split("(")[0]
        for f in scan_paths([str(tmp_path)])
        if f.code == "A009"
    ]


@pytest.mark.parametrize(
    "modifier",
    [
        "modifier onlyOwner() { _; }",
        "modifier onlyOwner() { require(owner != address(0)); _; }",
        "modifier onlyOwner() { require(msg.sender != address(0)); _; }",
        "modifier onlyOwner() { require(msg.sender == msg.sender); _; }",
        "modifier onlyOwner() { require(msg.sender == tx.origin); _; }",
        "modifier onlyOwner() { require(msg.sender.code.length == 0); _; }",
        "modifier onlyOwner() { require(balances[msg.sender] > 0); _; }",
        "modifier onlyOwner() { require(!members[msg.sender]); _; }",
        "modifier onlyOwner() { if (msg.sender == owner) revert(); _; }",
        "modifier onlyOwner() { if (msg.sender != owner) { next = msg.sender; } _; }",
        "modifier onlyOwner() { _check(); _; } function _check() internal view { owner; }",
        "modifier onlyOwner() { _check(); _; }"
        " function _check() internal view { if (msg.sender != owner) return; }",
    ],
)
def test_a_modifier_that_lets_everyone_in_is_not_a_check(tmp_path: Path, modifier: str) -> None:
    code = modifier + "\nfunction pause() external onlyOwner { next = owner; }"
    assert open_functions(tmp_path, code) == ["pause"]


def test_the_message_names_the_modifier_that_checks_nothing(tmp_path: Path) -> None:
    code = """
    modifier onlyOwner() { _; }
    function setOwner(address a) public onlyOwner { owner = a; }
    """
    write(tmp_path, "C.sol", f"contract C {{{OWNED}{code}}}")
    (finding,) = [f for f in scan_paths([str(tmp_path)]) if f.code == "A009"]
    assert 'modifier "onlyOwner" does not restrict the caller' in finding.message


@pytest.mark.parametrize(
    "modifier",
    [
        'modifier guarded() { require(msg.sender == owner, "no"); _; }',
        "modifier guarded() { if (owner != msg.sender) revert(); _; }",
        "modifier guarded() { if (!members[msg.sender]) { revert(); } _; }",
        "modifier guarded() { if (msg.sender == owner) _; }",
        "modifier guarded { if (msg.sender != owner) throw; _; }",
        "modifier guarded() { require(msg.sender == owner || members[msg.sender]); _; }",
        "modifier guarded() { require(owner == address(0) || members[msg.sender] == true); _; }",
        "modifier guarded() { address who = msg.sender; require(who == owner); _; }",
        "modifier guarded() { bool ok = members[msg.sender]; require(ok); _; }",
        "modifier guarded() { require(mine()); _; }"
        " function mine() internal view returns (bool) { return msg.sender == owner; }",
        "modifier guarded() { _check(msg.sender); _; }"
        " function _check(address who) internal view { if (who != owner) revert(); }",
        "modifier guarded() { _check(); _; }"
        " function _check() internal view { _check(_msgSender()); }"
        "\n function _check(address who) internal view { if (!members[who]) revert(); }",
        "modifier guarded() { manager.checkRole(1, msg.sender); _; }",
    ],
)
def test_a_modifier_is_read_not_matched_by_name(tmp_path: Path, modifier: str) -> None:
    code = modifier + "\nfunction setOwner(address a) external guarded { owner = a; }"
    assert open_functions(tmp_path, code) == []


@pytest.mark.parametrize(
    ("body", "flagged"),
    [
        ("if (msg.sender == next) { owner = next; }", False),
        ("if (msg.sender == next) owner = next;", False),
        ("if (msg.sender == next) { next = address(0); } owner = next;", True),
        ("if (a != next) { require(msg.sender == owner); } owner = a;", True),
        ("if (msg.sender != owner) return; owner = a;", False),
        ("owner = a; if (msg.sender != owner) return;", True),
        ("_checkOwner(); owner = a;", False),
        ("_log(msg.sender); owner = a;", True),
        ("require(hasRole(ADMIN, msg.sender)); owner = a;", False),
        ("address owner = msg.sender; balances[owner] = 1;", False),
        ("require(owner == address(0)); owner = a;", False),
        ("require(a != address(0)); owner = a;", True),
        ("LibDiamond.enforceIsContractOwner(); owner = a;", False),
        ("require(ecrecover(h, v, r, s) == owner); owner = a;", False),
        ("address by = ecrecover(h, v, r, s); require(by != address(0)); owner = a;", True),
        ("assembly { if iszero(eq(caller(), sload(0))) { revert(0, 0) } } owner = a;", False),
        ("address(this).delegatecall(data);", False),
        ("a.delegatecall(data);", True),
    ],
)
def test_the_check_has_to_cover_the_sensitive_step(
    tmp_path: Path, body: str, flagged: bool
) -> None:
    code = f"function change(address a) external {{ {body} }}"
    assert open_functions(tmp_path, code) == (["change"] if flagged else [])


def test_follows_inherited_checks_and_helpers(tmp_path: Path) -> None:
    base = """
    contract Base {
        address internal boss;
        modifier onlyBoss() { require(msg.sender == boss); _; }
        function _hand(address to) internal { boss = to; }
        function _handSafely(address to) internal onlyBoss { boss = to; }
    }
    """
    child = """
    contract D is Base {
        function good(address a) external onlyBoss { _hand(a); }
        function alsoGood(address a) external { _handSafely(a); }
        function bad(address a) external { _hand(a); }
    }
    """
    assert open_functions(tmp_path, "", base + child) == ["bad"]


def test_finds_the_owner_variable_by_how_it_is_used(tmp_path: Path) -> None:
    # Rubixi: the contract was renamed and its old constructor stayed behind.
    code = """
    contract Rubixi {
        address private creator;
        function DynamicPyramid() { creator = msg.sender; }
        function collect() { if (msg.sender != creator) throw; creator.send(1); }
    }
    """
    assert open_functions(tmp_path, "", code) == ["DynamicPyramid"]


def test_old_constructor_is_not_an_open_function(tmp_path: Path) -> None:
    code = "contract Old {\n address owner;\n function Old() public { owner = msg.sender; }\n}"
    assert open_functions(tmp_path, "", code) == []


def test_burning_your_own_and_paying_for_a_mint_are_fine(tmp_path: Path) -> None:
    code = """
    function burn(uint256 n) external { _burn(msg.sender, n); }
    function mint(uint256 n) external {
        token.transferFrom(msg.sender, address(this), n);
        _mint(msg.sender, n);
    }
    """
    assert open_functions(tmp_path, code) == []
    faucet = "function mint(uint256 n) external { _mint(msg.sender, n); emit Mint(msg.sender, n); }"
    other = "function burn(address a) external { balances[a] = 0; emit Burn(msg.sender, a); }"
    assert open_functions(tmp_path, faucet + "\n" + other) == ["mint", "burn"]


def test_token_owner_is_not_the_contract_owner(tmp_path: Path) -> None:
    code = """
    mapping(uint256 => address) internal _owners;
    function take(uint256 id) external { _owners[id] = msg.sender; }
    """
    assert open_functions(tmp_path, code) == []
