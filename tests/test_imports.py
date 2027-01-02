from __future__ import annotations

import os
from pathlib import Path

import pytest

from sibaudit.cache import ScanCache
from sibaudit.imports import Imports
from sibaudit.scanner import scan_paths

OWNED = """pragma solidity ^0.8.20;
contract Owned {
    address internal boss = msg.sender;
    modifier onlyOwner() { require(msg.sender == boss); _; }
}
"""
# Same name, no check.
FAKE = OWNED.replace("msg.sender == boss", "boss != address(0)")
VAULT = """pragma solidity ^0.8.20;
{line}
contract Vault is {base} {{
    function close() external onlyOwner {{
        selfdestruct(payable(msg.sender));
    }}
}}
"""


def write(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


def vault(line: str, base: str = "Owned") -> str:
    return VAULT.format(line=line, base=base)


def codes(path: Path) -> list[str]:
    return [f.code for f in scan_paths([str(path)])]


@pytest.mark.parametrize(
    ("line", "base"),
    [
        ('import "./Owned.sol";', "Owned"),
        ("import './Owned.sol';", "Owned"),
        ('import {Owned} from "./Owned.sol";', "Owned"),
        ('import {Owned as Gate} from "./Owned.sol";', "Gate"),
        ('import {\n    Other,\n    Owned\n} from "./Owned.sol";', "Owned"),
        ('import * as lib from "./Owned.sol";', "lib.Owned"),
        ('import "./Owned.sol" as lib;', "lib.Owned"),
        ('import "./Again.sol";', "Owned"),
        ('import "./sub/../Owned.sol";', "Owned"),
    ],
)
def test_reads_the_modifier_where_it_is(tmp_path: Path, line: str, base: str) -> None:
    path = write(tmp_path, "Vault.sol", vault(line, base))
    write(tmp_path, "Again.sol", 'import "./Owned.sol";')
    write(tmp_path, "Owned.sol", OWNED)
    assert "A009" not in codes(path)
    write(tmp_path, "Owned.sol", FAKE)
    assert "A009" in codes(path)


def test_a_name_that_was_not_imported_is_not_followed(tmp_path: Path) -> None:
    path = write(tmp_path, "Vault.sol", vault('import {Other} from "./Owned.sol";'))
    write(tmp_path, "Owned.sol", FAKE)
    # The name of the modifier is all there is to go by.
    assert "A009" not in codes(path)


@pytest.mark.parametrize(
    ("config", "where"),
    [
        (("remappings.txt", "@gate/=vendor/gate/\n"), "vendor/gate/Owned.sol"),
        (("remappings.txt", "src/:@gate/=vendor/gate/\n@g=x\n"), "vendor/gate/Owned.sol"),
        (
            ("foundry.toml", '[profile.default]\nremappings = ["@gate/=vendor/gate/"]\n'),
            "vendor/gate/Owned.sol",
        ),
        (("package.json", "{}"), "node_modules/@gate/Owned.sol"),
        (("foundry.toml", ""), "lib/@gate/src/Owned.sol"),
        (("foundry.toml", "not [ toml"), "lib/@gate/contracts/Owned.sol"),
    ],
)
def test_finds_packages(tmp_path: Path, config: tuple[str, str], where: str) -> None:
    write(tmp_path, *config)
    write(tmp_path, where, FAKE)
    path = write(tmp_path, "src/deep/Vault.sol", vault('import {Owned} from "@gate/Owned.sol";'))
    assert "A009" in codes(path)


def test_base_of_a_base(tmp_path: Path) -> None:
    write(tmp_path, "Owned.sol", FAKE)
    write(tmp_path, "Middle.sol", 'import "./Owned.sol";\ncontract Middle is Owned {}\n')
    path = write(tmp_path, "Vault.sol", vault('import {Middle} from "./Middle.sol";', "Middle"))
    assert "A009" in codes(path)


def test_files_that_import_each_other(tmp_path: Path) -> None:
    write(tmp_path, "A.sol", 'import "./B.sol";\ncontract A is B {}\n')
    write(tmp_path, "B.sol", 'import "./A.sol";\ncontract B is A, Missing {}\n')
    assert codes(tmp_path / "A.sol") == []


def test_findings_stay_with_their_file(tmp_path: Path) -> None:
    base = (
        "pragma solidity ^0.8.20;\ncontract Base {\n"
        "    function auth() internal { require(tx.origin == msg.sender); }\n}\n"
    )
    write(tmp_path, "Base.sol", base)
    path = write(tmp_path, "Child.sol", 'import "./Base.sol";\ncontract Child is Base { }\n')
    assert codes(path) == []
    assert {f.file_path.name for f in scan_paths([str(tmp_path)])} == {"Base.sol"}


def test_reentrancy_through_an_imported_helper(tmp_path: Path) -> None:
    bank = """pragma solidity ^0.8.20;
    contract Bank {
        mapping(address => uint256) internal balances;
        function _clear(address who) internal { balances[who] = 0; }
    }
    """
    child = """pragma solidity ^0.8.20;
    import "./Bank.sol";
    contract Child is Bank {
        function withdraw() external {
            (bool ok, ) = msg.sender.call{value: balances[msg.sender]}("");
            require(ok);
            _clear(msg.sender);
        }
    }
    """
    write(tmp_path, "Bank.sol", bank)
    assert "A008" in codes(write(tmp_path, "Child.sol", child))


def test_withdraw_function_in_the_base(tmp_path: Path) -> None:
    safe = """contract Safe {
        function take() external { payable(msg.sender).transfer(1); }
    }
    """
    child = 'import "./Safe.sol";\ncontract Child is Safe {\n    receive() external payable {}\n}\n'
    path = write(tmp_path, "Child.sol", child)
    assert "A019" in codes(path)
    write(tmp_path, "Safe.sol", safe)
    assert "A019" not in codes(path)


def test_same_result_with_more_jobs(tmp_path: Path) -> None:
    write(tmp_path, "Owned.sol", FAKE)
    for number in range(4):
        write(tmp_path, f"V{number}.sol", vault('import "./Owned.sol";'))
    assert scan_paths([str(tmp_path)], jobs=2) == scan_paths([str(tmp_path)])


def test_only_sol_files_are_read(tmp_path: Path) -> None:
    write(tmp_path, "notes.txt", FAKE)
    bases = Imports().bases_for(tmp_path / "V.sol", vault('import "./notes.txt";'))
    assert bases.lines == ()
    assert bases.depends_on == {}


def test_cache_notices_a_changed_base(tmp_path: Path) -> None:
    path = write(tmp_path, "Vault.sol", vault('import "./Owned.sol";'))

    def scan() -> tuple[bool, int]:
        cache = ScanCache.load(tmp_path / "cache.json", key="k")
        found = scan_paths([str(path)], cache=cache)
        cache.save()
        return "A009" in [f.code for f in found], cache.hits

    assert scan() == (False, 0)
    assert scan() == (False, 1)
    # It was missing before.
    write(tmp_path, "Owned.sol", FAKE)
    assert scan() == (True, 0)
    assert scan() == (True, 1)
    write(tmp_path, "Owned.sol", OWNED)
    assert scan() == (False, 0)
    os.remove(tmp_path / "Owned.sol")
    assert scan() == (False, 0)


def test_initializer_from_a_library(tmp_path: Path) -> None:
    initializable = """contract Initializable {
        struct S { uint64 _initialized; bool _initializing; }
        function _s() private pure returns (S storage $) { assembly { $.slot := 1 } }
        modifier initializer() {
            S storage $ = _s();
            bool isTopLevelCall = !$._initializing;
            uint64 initialized = $._initialized;
            bool initialSetup = initialized == 0 && isTopLevelCall;
            bool construction = initialized == 1 && address(this).code.length == 0;
            if (!initialSetup && !construction) { revert(); }
            $._initialized = 1;
            _;
        }
    }
    """
    child = """import "./Initializable.sol";
    contract Child is Initializable {
        address owner;
        function initialize(address next) public initializer { owner = next; }
    }
    """
    write(tmp_path, "Initializable.sol", initializable)
    path = write(tmp_path, "Child.sol", child)
    assert "A009" not in codes(path)
    write(tmp_path, "Initializable.sol", initializable.replace("$._initialized = 1;", ""))
    assert "A009" in codes(path)


def test_modifier_that_asks_another_contract(tmp_path: Path) -> None:
    managed = """contract Managed {
        IManager manager;
        modifier restricted() { _check(msg.sender, msg.data); _; }
        function _check(address caller, bytes calldata data) internal {
            (bool now_, uint32 delay) = Lib.canCall(manager, caller, address(this), bytes4(data));
            if (!now_) { if (delay > 0) { manager.consume(caller, data); } else { revert(); } }
        }
    }
    """
    child = """import "./Managed.sol";
    contract Child is Managed {
        function close() external restricted { selfdestruct(payable(msg.sender)); }
    }
    """
    write(tmp_path, "Managed.sol", managed)
    assert "A009" not in codes(write(tmp_path, "Child.sol", child))
