from __future__ import annotations

from pathlib import Path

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
