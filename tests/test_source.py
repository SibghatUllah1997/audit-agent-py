from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.rules import RULES, Rule
from sibaudit.scanner import scan_source
from sibaudit.source import code_only_lines, without_comments


def test_line_comment_is_dropped_and_line_count_stays() -> None:
    lines = ["uint x; // leftover", "// whole line", "uint y;"]
    assert without_comments(lines) == ["uint x; ", "", "uint y;"]


def test_block_comment_can_span_lines() -> None:
    lines = ["uint x; /* start", "still comment", "end */ uint y;"]
    assert without_comments(lines) == ["uint x; ", "", " uint y;"]


def test_slashes_inside_a_string_are_not_a_comment() -> None:
    line = 'string s = "http://example.com"; address a = tx.origin;'
    assert without_comments([line]) == [line]


def test_block_markers_inside_a_string_are_not_a_comment() -> None:
    line = 'string s = "/* not a comment */"; uint x = 1;'
    assert without_comments([line]) == [line]


def test_escaped_quotes_do_not_end_the_string() -> None:
    line = r'string s = "say \"// hi\""; uint x = 1;'
    assert without_comments([line]) == [line]


def test_code_only_lines_blanks_string_interiors() -> None:
    line = 'string s = "tx.origin"; address a = tx.origin;'
    assert code_only_lines([line]) == ['string s = ""; address a = tx.origin;']


def test_natspec_and_trailing_comment_on_code() -> None:
    lines = ["/// @notice docs", "function f() public { } // body"]
    assert without_comments(lines) == ["", "function f() public { } "]


def _scan(source: str) -> list:
    return scan_source(source, Path("C.sol"))


def test_commented_tx_origin_is_not_a001() -> None:
    source = """
pragma solidity 0.8.20;
contract C {
    // address a = tx.origin;
    /* address b = tx.origin; */
    function f() external {
        address c = msg.sender;
    }
}
"""
    assert [f.code for f in _scan(source) if f.code == "A001"] == []


def test_tx_origin_after_a_url_string_is_still_a001() -> None:
    source = """
pragma solidity 0.8.20;
contract C {
    function f() external {
        string memory s = "http://example.com"; address a = tx.origin;
    }
}
"""
    findings = [f for f in _scan(source) if f.code == "A001"]
    assert len(findings) == 1
    assert "tx.origin" in findings[0].line_text
    assert "http://example.com" in findings[0].line_text


def test_finding_line_text_keeps_the_original_trailing_comment() -> None:
    source = """
pragma solidity 0.8.20;
contract C {
    function f() external {
        address a = tx.origin; // keep this note
    }
}
"""
    findings = [f for f in _scan(source) if f.code == "A001"]
    assert findings and findings[0].line_text.endswith("// keep this note")


def test_block_comment_with_a_brace_does_not_end_the_function() -> None:
    source = """
pragma solidity 0.8.20;
contract C {
    function f() external {
        /* } */
        address a = tx.origin;
    }
}
"""
    findings = [f for f in _scan(source) if f.code == "A001"]
    assert len(findings) == 1


def test_timestamp_after_a_same_line_block_comment_is_still_a006() -> None:
    source = """
pragma solidity 0.8.20;
contract C {
    function f() external view returns (uint256) {
        /* seed */ return block.timestamp;
    }
}
"""
    assert any(f.code == "A006" for f in _scan(source))


def test_comment_between_two_words_leaves_a_space() -> None:
    assert without_comments(["uint/* wei */x;"]) == ["uint x;"]
    assert code_only_lines(["a = b/* c */;"]) == ["a = b ;"]


def test_unclosed_string_does_not_swallow_the_next_line() -> None:
    assert code_only_lines(['s = "open', "x = 1;"]) == ['s = ""', "x = 1;"]


def test_text_in_a_string_is_not_code() -> None:
    source = """pragma solidity 0.8.20;
import "@openzeppelin/contracts-4.9.3/token/ERC20/IERC20.sol";
contract C {
    function f(uint256 a) external pure {
        require(a > 0, "tx.origin, block.timestamp and selfdestruct(x) are banned");
        revert("x.delegatecall(y) with 2300 gas, blockhash(1)");
    }
}
"""
    assert _scan(source) == []


def test_unnamed_parameter_does_not_shadow() -> None:
    source = """pragma solidity 0.8.20;
abstract contract C {
    function supply()
        external view virtual returns (uint256);
    function mint(uint256 /* amount */, address to) external virtual;
}
"""
    assert "A005" not in {f.code for f in _scan(source)}


NOISE = "tx.origin; block.timestamp } { selfdestruct(a); x.delegatecall(y); 123 \" ' require(ok)"


@pytest.mark.parametrize("rule", RULES, ids=lambda rule: rule.code)
def test_comments_change_no_rule(rule: Rule) -> None:
    # Whatever a comment says, it can neither trigger a rule nor silence one.
    def found(source: str) -> list[tuple[int, str]]:
        return sorted((f.line_number, f.code) for f in _scan(source))

    for sample in (rule.flagged, rule.fixed):
        lines = sample.splitlines()
        assert found("\n".join(f"{line} // {NOISE}" for line in lines)) == found(sample)
        assert found("\n".join(f"/* {NOISE} */ {line}" for line in lines)) == found(sample)
