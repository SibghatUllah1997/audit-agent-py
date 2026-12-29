from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_paths, scan_source


def write(tmp_dir: Path, rel: str, text: str) -> Path:
    p = tmp_dir / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def test_flags_call_then_state_update(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Vault {
        mapping(address => uint256) public balances;
        function withdraw() external {
            uint256 amount = balances[msg.sender];
            (bool ok, ) = msg.sender.call{value: amount}("");
            require(ok);
            balances[msg.sender] = 0;
        }
    }
    """.strip()
    file_path = write(tmp_path, "Vault.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert any(f.code == "A008" and f.file_path == file_path for f in findings)


def test_does_not_flag_effects_before_interaction(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Vault {
        mapping(address => uint256) public balances;
        function withdraw() external {
            uint256 amount = balances[msg.sender];
            balances[msg.sender] = 0;
            (bool ok, ) = msg.sender.call{value: amount}("");
            require(ok);
        }
    }
    """.strip()
    write(tmp_path, "SafeVault.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert not any(f.code == "A008" for f in findings)


def test_does_not_flag_call_without_later_write(tmp_path: Path) -> None:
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
    assert not any(f.code == "A008" for f in findings)


def test_ether_transfer_has_too_little_gas_to_reenter(tmp_path: Path) -> None:
    code = """
    pragma solidity ^0.8.20;
    contract Pay {
        mapping(address => uint256) public owed;
        function pay() external {
            uint256 amount = owed[msg.sender];
            payable(msg.sender).transfer(amount);
            owed[msg.sender] = 0;
        }
    }
    """.strip()
    write(tmp_path, "Pay.sol", code)
    findings = scan_paths([str(tmp_path)])
    # A022 still points at the 2300 gas stipend.
    assert {f.code for f in findings} >= {"A022"}
    assert not any(f.code == "A008" for f in findings)


def test_token_transfer_can_reenter_through_a_hook() -> None:
    body = """
        uint256 amount = owed[msg.sender];
        token.transfer(msg.sender, amount);
        owed[msg.sender] = 0;
    """
    assert reported(f"function pay() external {{{body}}}") == ["owed"]


def test_ignore_next_line_skips_reentrancy_call(tmp_path: Path) -> None:
    code = """
    // SPDX-License-Identifier: MIT
    pragma solidity ^0.8.20;
    contract Vault {
        mapping(address => uint256) public balances;
        function withdraw() external {
            uint256 amount = balances[msg.sender];
            // sibaudit:ignore-next-line
            (bool ok, ) = msg.sender.call{value: amount}("");
            require(ok);
            balances[msg.sender] = 0;
        }
    }
    """.strip()
    write(tmp_path, "Ignored.sol", code)
    findings = scan_paths([str(tmp_path)])
    assert not any(f.code == "A008" for f in findings)


def reported(functions: str) -> list[str]:
    """Names of the variables that A008 says are updated too late."""
    source = f"pragma solidity 0.8.20;\ncontract Vault {{\n{functions}\n}}\n"
    findings = scan_source(source, Path("Vault.sol"))
    return [f.message.split('"')[1] for f in findings if f.code == "A008"]


CALL = '(bool ok, ) = msg.sender.call{value: amount}(""); require(ok);'


@pytest.mark.parametrize(
    "body",
    [
        "require(owed[msg.sender] >= amount); msg.sender.call.value(amount)();"
        " owed[msg.sender] -= amount;",
        "if (owed[msg.sender] >= amount) { if (msg.sender.call.value(amount)())"
        " { owed[msg.sender] -= amount; } }",
        f"Account storage a = owed[msg.sender]; require(a.left > 0); {CALL} a.left = 0;",
        f"var a = owed[msg.sender]; if (a.left > 0) {{ {CALL} a.left -= amount; }}",
        f"require(owed[msg.sender] > 0); {CALL} delete owed[msg.sender];",
        f"require(owed.length > 0); {CALL} owed.pop();",
        f"uint256 n = owed; {CALL} owed++;",
        f"uint256 n = owed; {CALL} (n, owed) = (0, 0);",
    ],
)
def test_flags_every_way_to_write_too_late(body: str) -> None:
    assert reported(f"function f(uint256 amount) external {{ {body} }}") == ["owed"]


@pytest.mark.parametrize(
    "body",
    [
        # nothing in storage changes after the call
        f"uint256 left = owed[msg.sender]; {CALL} left = 0;",
        f"Account memory a = owed[msg.sender]; {CALL} a.left = 0;",
        # written after the call, but never looked at before it
        f"{CALL} lastPaid = amount;",
        # already updated, then put back when the call failed
        "uint256 left = owed[msg.sender]; owed[msg.sender] = 0;"
        " if (!msg.sender.send(left)) owed[msg.sender] = left;",
        "uint256 left = owed[msg.sender]; owed[msg.sender] = 0;"
        ' (bool ok, ) = msg.sender.call{value: left}(""); if (!ok) owed[msg.sender] = left;',
        # an inline lock
        f"require(!busy); busy = true; uint256 left = owed[msg.sender]; {CALL}"
        " owed[msg.sender] = 0; busy = false;",
        # the call and the write are never in the same run
        f"if (owed[msg.sender] > 0) {{ {CALL} return; }} owed[msg.sender] = 1;",
        f"if (owed[msg.sender] > 0) {{ {CALL} }} else {{ owed[msg.sender] = 1; }}",
        f"if (owed[msg.sender] > 0) {{ {CALL} }} else if (amount > 1) {{ }}"
        " else owed[msg.sender] = 1;",
        # a static call cannot change state on the way back in
        '(bool ok, ) = msg.sender.staticcall(""); require(ok && owed[msg.sender] > 0);'
        " owed[msg.sender] = 0;",
    ],
)
def test_accepts_code_that_leaves_no_stale_value(body: str) -> None:
    assert reported(f"function f(uint256 amount) external {{ {body} }}") == []


@pytest.mark.parametrize("modifier", ["nonReentrant", "noReentrancy", "lock"])
def test_a_reentrancy_guard_silences_the_rule(modifier: str) -> None:
    body = f"uint256 amount = owed[msg.sender]; {CALL} owed[msg.sender] = 0;"
    assert reported(f"function f() external {modifier} {{ {body} }}") == []


def test_follows_a_call_made_by_an_internal_function() -> None:
    assert reported(
        """
        function claim() external {
            require(!claimed[msg.sender]);
            _pay(1 ether);
            claimed[msg.sender] = true;
        }
        function _pay(uint256 amount) internal { _send(amount); }
        function _send(uint256 amount) private { msg.sender.call{value: amount}(""); }
        """
    ) == ["claimed"]


def test_follows_a_write_made_by_an_internal_function() -> None:
    assert reported(
        """
        function redeem(uint256 amount) external {
            require(shares[msg.sender] >= amount);
            (bool ok, ) = msg.sender.call{value: amount}("");
            _burn(amount);
        }
        function _burn(uint256 amount) internal { shares[msg.sender] -= amount; }
        """
    ) == ["shares"]


def test_does_not_mix_up_two_contracts_in_one_file() -> None:
    source = """
    contract Other {
        function _done() internal { shares[msg.sender] = 0; }
    }
    contract Vault {
        function redeem(uint256 amount) external {
            require(shares[msg.sender] >= amount);
            (bool ok, ) = msg.sender.call{value: amount}("");
            _done();
        }
        function _done() internal { emit Done(); }
    }
    """
    assert not [f for f in scan_source(source, Path("Two.sol")) if f.code == "A008"]
    inherited = source.replace("contract Vault", "contract Vault is Other")
    assert [f for f in scan_source(inherited, Path("Two.sol")) if f.code == "A008"]
