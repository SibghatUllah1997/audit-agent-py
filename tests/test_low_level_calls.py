from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_source


def lines_with(code: str, body: str, *, header: str = "function f() external") -> list[int]:
    """Lines of `body` (1-based) that the rule reports."""
    source = f"pragma solidity 0.8.20;\ncontract C {{\n{header} {{\n{body}\n}}\n}}\n"
    return [f.line_number - 3 for f in scan_source(source, Path("C.sol")) if f.code == code]


@pytest.mark.parametrize(
    "statement",
    [
        'to.call("");',
        'to.call{value: 1 ether}("");',
        'to.call{value: 1 ether, gas: 5000}("");',
        "to.call.value(1 ether)();",
        "to.call.value(1 ether).gas(5000)(data);",
        "to.call.gas(5000).value(1 ether)(data);",
        "payable(users[id].wallet).send(1 ether);",
        'if (ready) to.call("");',
        'if (ready) { } else to.call("");',
        '(, bytes memory out) = to.call("");\nemit Out(out);',
        '(bool ok, ) = to.call("");',
        '(bool ok, ) = to.call("");\nemit Sent(ok);',
        '(bool ok, ) = to.call("");\nok = true;',
        "bool ok = to.send(1);",
    ],
)
def test_flags_a_dropped_result(statement: str) -> None:
    assert lines_with("A002", statement) == [1]


@pytest.mark.parametrize(
    "statement",
    [
        "require(to.send(1 ether));",
        "if (!to.send(1 ether)) revert Failed();",
        "if (to.call.value(1 ether)()) { paid = true; }",
        "return to.send(1 ether);",
        "sent = to.send(1 ether) && sent;",
        '(bool ok, ) = to.call("");\nrequire(ok);',
        '(bool ok, ) = to.call("");\na();\nb();\nc();\nd();\nrequire(ok);',
        '(bool ok, bytes memory out) = to.call("");\nAddress.verifyCallResult(ok, out);',
        '(bool ok, bytes memory out) = to.call("");\nassembly { if iszero(ok) { revert(0, 0) } }',
        '(ok, ) = to.call("");\nif (ok) return;',
        "to.transfer(1 ether);",
        "token.transfer(to, 1);",
        'token.send(to, 1, "");',
        "bytes4 selector = to.call.selector;",
    ],
)
def test_accepts_a_result_that_is_used(statement: str) -> None:
    assert lines_with("A002", statement) == []


def test_call_split_over_lines_is_reported_on_the_line_of_the_call() -> None:
    body = "target\n    .call{\n        value: msg.value\n    }(\n        data\n    );"
    assert lines_with("A002", body) == [2]


def test_named_return_value_hands_the_flag_to_the_caller() -> None:
    header = "function f(address to) internal returns (bool ok, bytes memory out)"
    assert lines_with("A002", "(ok, out) = to.call(data);", header=header) == []


def test_a_check_in_the_next_function_does_not_count() -> None:
    body = '(bool ok, ) = to.call("");\n}\nfunction g(bool ok) external {\nrequire(ok);'
    assert lines_with("A002", body) == [1]


def test_calls_in_comments_and_strings_are_not_code() -> None:
    body = '// to.call("");\n/* to.call("");\n to.send(1); */\nstring memory s = "to.call(x);";'
    assert lines_with("A002", body) == []
