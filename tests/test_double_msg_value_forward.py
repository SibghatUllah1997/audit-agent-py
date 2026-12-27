from __future__ import annotations

from pathlib import Path

from sibaudit.rules import format_explain, format_rule_list, get_rule
from sibaudit.scanner import scan_paths
from sibaudit.suggest import hint_for


def _scan(tmp_path: Path, source: str) -> list:
    (tmp_path / "C.sol").write_text("pragma solidity 0.8.20;\n" + source)
    return [f for f in scan_paths([str(tmp_path)]) if f.code == "A071"]


def test_flags_two_forwards_of_msg_value(tmp_path: Path) -> None:
    source = """
contract Splitter {
    address payable public treasury;
    address payable public rewards;

    function forwardBoth() external payable {
        (bool okT, ) = treasury.call{value: msg.value}("");
        require(okT);
        (bool okR, ) = rewards.call{value: msg.value}("");
        require(okR);
    }
}
"""
    findings = _scan(tmp_path, source)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.severity == "HIGH"
    assert finding.line_number == 10
    assert '"forwardBoth"' in finding.message
    assert "msg.value" in finding.message
    assert "rewards.call{value: msg.value}" in finding.line_text
    hint = hint_for("A071", finding.message)
    assert "once" in hint


def test_flags_transfer_send_old_syntax_and_options(tmp_path: Path) -> None:
    source = """
contract Payout {
    function mixed(address payable a, address payable b) external payable {
        a.transfer(msg.value);
        b.send(msg.value);
    }
    function legacy(address a, address b) external payable {
        a.call.value(msg.value)("");
        b.call.value(msg.value)("");
    }
    function withGas(address a, address b) external payable {
        a.call{gas: 10000, value: msg.value}("");
        b.call{
            value: msg.value
        }("");
    }
    function viaLibrary(address a, address b) external payable {
        sendValue(payable(a), msg.value);
        sendValue(payable(b), msg.value);
    }
    function castAmount(address a, address b) external payable {
        a.call{value: uint256(msg.value)}("");
        b.transfer(msg.value);
    }
}
"""
    findings = _scan(tmp_path, source)
    names = {f.message.split('"')[1] for f in findings}
    assert names == {"mixed", "legacy", "withGas", "viaLibrary", "castAmount"}


def test_split_amounts_and_single_forward_are_quiet(tmp_path: Path) -> None:
    source = """
contract Splitter {
    function halves(address payable a, address payable b) external payable {
        uint256 half = msg.value >> 1;
        a.call{value: half}("");
        b.call{value: msg.value - half}("");
    }
    function once(address payable a) external payable {
        a.call{value: msg.value}("");
    }
    function separate(address payable a) external payable {
        a.call{value: msg.value}("");
    }
    function separateToo(address payable b) external payable {
        b.call{value: msg.value}("");
    }
    function fixedAmounts(address payable a, address payable b) external payable {
        a.call{value: 1 ether}("");
        b.call{value: 2 ether}("");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_if_else_arms_are_quiet(tmp_path: Path) -> None:
    source = """
contract Router {
    function pick(address payable a, address payable b, bool first) external payable {
        if (first) {
            a.call{value: msg.value}("");
        } else {
            b.call{value: msg.value}("");
        }
    }
    function pickNoBraces(address payable a, address payable b, bool first) external payable {
        if (first) a.transfer(msg.value);
        else b.transfer(msg.value);
    }
    function pickThree(
        address payable a,
        address payable b,
        address payable c,
        uint256 k
    ) external payable {
        if (k == 1) {
            a.call{value: msg.value}("");
        } else if (k == 2) {
            b.call{value: msg.value}("");
        } else {
            c.call{value: msg.value}("");
        }
    }
    function nestedInElse(
        address payable a,
        address payable b,
        bool first,
        bool second
    ) external payable {
        if (first) {
            a.call{value: msg.value}("");
        } else {
            if (second) {
                b.call{value: msg.value}("");
            }
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_branch_that_returns_before_next_forward_is_quiet(tmp_path: Path) -> None:
    source = """
contract Router {
    function earlyReturn(address payable a, address payable b, bool first) external payable {
        if (first) {
            a.call{value: msg.value}("");
            return;
        }
        b.call{value: msg.value}("");
    }
    function bothArmsExit(address payable a, bool first) external payable {
        if (first) {
            a.call{value: msg.value}("");
            return;
        } else {
            revert("no");
        }
        a.call{value: msg.value}("");
    }
    function deadCode(address payable a, address payable b) external payable {
        a.call{value: msg.value}("");
        return;
        b.call{value: msg.value}("");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_conditional_return_still_flags(tmp_path: Path) -> None:
    source = """
contract Router {
    function maybeReturn(address payable a, address payable b, bool stop) external payable {
        a.call{value: msg.value}("");
        if (stop) {
            return;
        }
        b.call{value: msg.value}("");
    }
    function branchFallsThrough(address payable a, address payable b, bool first) external payable {
        if (first) {
            a.call{value: msg.value}("");
        }
        b.call{value: msg.value}("");
    }
    function sameArmTwice(address payable a, address payable b, bool first) external payable {
        if (first) {
            a.call{value: msg.value}("");
            b.call{value: msg.value}("");
        }
    }
}
"""
    findings = _scan(tmp_path, source)
    names = {f.message.split('"')[1] for f in findings}
    assert names == {"maybeReturn", "branchFallsThrough", "sameArmTwice"}


def test_loop_and_plain_block_still_flag(tmp_path: Path) -> None:
    source = """
contract Batch {
    function loopThenOne(address payable a, address payable b, uint256 n) external payable {
        for (uint256 i = 0; i < n; i++) {
            a.call{value: msg.value}("");
        }
        b.call{value: msg.value}("");
    }
    function inUnchecked(address payable a, address payable b) external payable {
        unchecked {
            a.call{value: msg.value}("");
        }
        b.send(msg.value);
    }
}
"""
    findings = _scan(tmp_path, source)
    names = {f.message.split('"')[1] for f in findings}
    assert names == {"loopThenOne", "inUnchecked"}


def test_try_catch_arms_are_quiet(tmp_path: Path) -> None:
    source = """
contract Fallback {
    function route(address payable a, address payable b) external payable {
        try a.call{value: msg.value}("") {
        } catch {
            b.call{value: msg.value}("");
        }
    }
    function routeBlocks(address target, address payable a, address payable b) external payable {
        try IThing(target).ping() {
            a.call{value: msg.value}("");
        } catch Error(string memory) {
            b.call{value: msg.value}("");
        }
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_comments_do_not_count(tmp_path: Path) -> None:
    source = """
contract Quiet {
    function one(address payable a, address payable b) external payable {
        a.call{value: msg.value}("");
        // b.call{value: msg.value}("");
        /* b.call{value: msg.value}(""); */
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_ignore_next_line_is_honored(tmp_path: Path) -> None:
    source = """
contract Splitter {
    function forwardBoth(address payable a, address payable b) external payable {
        a.call{value: msg.value}("");
        // sibaudit:ignore-next-line
        b.call{value: msg.value}("");
    }
}
"""
    assert _scan(tmp_path, source) == []


def test_explain_and_list_rules_include_a071() -> None:
    rule = get_rule("A071")
    assert rule is not None
    text = format_explain(rule)
    assert text.startswith("A071 (HIGH):")
    assert "msg.value" in text
    assert "forwardBoth" in text
    assert "A071  HIGH" in format_rule_list()
