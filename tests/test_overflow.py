from __future__ import annotations

from pathlib import Path

import pytest

from sibaudit.scanner import scan_source
from sibaudit.syntax import parse_body

STATE = """
    address owner;
    uint total;
    uint price;
    uint totalSupply;
    uint constant CAP = 1000;
    mapping(address => uint) balances;
    mapping(address => uint128) packed;
"""


def flagged(code: str, pragma: str = "0.6.12") -> list[str]:
    """The source lines A007 reports, for functions inside one contract."""
    source = f"pragma solidity {pragma};\ncontract C {{{STATE}{code}\n}}\n"
    found = scan_source(source, Path("C.sol"))
    return [f.line_text.strip() for f in found if f.code == "A007"]


@pytest.mark.parametrize(
    "line",
    [
        "total += x;",
        "total -= x;",
        "total *= x;",
        "total = total + x;",
        "uint half = total + (x);",
        "balances[msg.sender] = balances[msg.sender] - x;",
        "msg.sender.transfer(x * price);",
        "require(msg.value == x * price);",
        "if (total - x > 0) { total = 1; }",
        # The old classic: an unsigned number is never below zero.
        "require(balances[msg.sender] - x >= 0);",
        # A ceiling checked on a sum that has already wrapped is no ceiling.
        "require(total + x <= 1000);",
    ],
)
def test_caller_picks_the_number(line: str) -> None:
    assert flagged(f"function f(uint x) public payable {{\n{line}\n}}") == [line]


@pytest.mark.parametrize(
    "body",
    [
        # Nobody outside picks these.
        "total = total + price;",
        "for (uint i = 0; i < 10; i++) { total = total + i * 2; }",
        "total += msg.value;",
        "uint tokens = msg.value * price;",
        # Divisions do not wrap, and an index past the end reverts.
        "total = x / 2;",
        "total = x % 7;",
        # A subtraction that is checked before.
        "require(balances[msg.sender] >= x); balances[msg.sender] -= x;",
        "require(x <= balances[msg.sender]); balances[msg.sender] = balances[msg.sender] - x;",
        "if (balances[msg.sender] < x) revert(); balances[msg.sender] -= x;",
        "if (balances[msg.sender] < x) { return; } balances[msg.sender] -= x;",
        "if (balances[msg.sender] >= x) { balances[msg.sender] -= x; }",
        "uint mine = balances[msg.sender]; require(mine >= x); balances[msg.sender] = mine - x;",
        "require(total >= price && price >= x); total = total - x;",
        # An addition, before or after.
        "require(total + x >= total); total += x;",
        "uint sum = total + x; require(sum >= x); total = sum;",
        "uint sum = total + x; if (sum < total) { revert(); } total = sum;",
        "total += x; require(x <= CAP);",
        # A product.
        "uint c = x * price; require(x == 0 || c / x == price); total = c;",
        "if (x == 0) { return; } uint c = x * price; assert(c / x == price);",
        "require(x <= CAP); total = x * price;",
        # Held down by something that reverts.
        "balances[msg.sender] = balances[msg.sender].sub(x); total = total + x;",
        "token.transferFrom(msg.sender, address(this), x); total += x;",
        # A share of a number is never more than the number.
        "require(x <= CAP); uint fee = x * price / 100; total = x - fee;",
        "if (x != 0) { total = x - 1; }",
        "if (x > 2) { total = x - 3; }",
        # One account's tokens are part of the supply.
        "require(balances[msg.sender] >= x); balances[msg.sender] -= x; totalSupply -= x;",
        "assembly { let y := add(x, 1) }",
    ],
)
def test_number_that_cannot_wrap(body: str) -> None:
    assert flagged(f"function f(uint x) public payable {{\n{body}\n}}") == []


@pytest.mark.parametrize(
    "body",
    [
        # Checked against something else.
        "require(price >= x);\ntotal -= x;",
        # Checked, but the balance went down in between.
        "require(total >= x); total -= price;\ntotal -= x;",
        # Checked in a branch that may not run.
        "if (price > 5) { require(total >= x); }\ntotal -= x;",
        # Both sides are the caller's.
        "require(x >= y);\ntotal += x;",
        # `or` leaves a way around.
        "require(total >= x || price == 0);\ntotal -= x;",
        # One token can be any number of wei, so a limit in tokens is not enough.
        "require(balances[msg.sender] >= x);\ntotal = x * price;",
    ],
)
def test_check_that_is_not_enough(body: str) -> None:
    last = body.splitlines()[-1]
    assert flagged(f"function f(uint x, uint y) public {{\n{body}\n}}") == [last]


def test_narrow_types() -> None:
    wide = "function f(uint8 n, uint v) public {\nuint amount = uint(n) * v;\n}"
    assert flagged(wide) == ["uint amount = uint(n) * v;"]
    # Both fit in the wider type.
    assert flagged("function f(uint64 n, uint64 m) public {\ntotal = uint(n) * m;\n}") == []
    assert flagged("function f(uint64 n) public {\ntotal += n;\n}") == []
    # It can fill the variable it is added to.
    grows = "function f(uint128 n) public {\npacked[msg.sender] += n;\n}"
    assert flagged(grows) == ["packed[msg.sender] += n;"]
    assert flagged("function f(uint8 a, uint8 b) public {\nuint8 c = a + b;\n}") == [
        "uint8 c = a + b;"
    ]


def test_arrays_and_structs_are_the_callers_too() -> None:
    code = (
        "struct Order { uint amount; uint64 until; }\n"
        "function f(uint[] memory parts) public {\ntotal += parts[0];\n}\n"
        "function g(Order memory order) public {\ntotal += order.amount;\ntotal += order.until;\n}"
    )
    assert flagged(code) == ["total += parts[0];", "total += order.amount;"]


def test_follows_the_value_into_helpers() -> None:
    helper = "function _take(address who, uint v) internal {\nbalances[who] -= v;\n}\n"
    open_ = "function f(uint x) public { _take(msg.sender, x); }"
    check = "require(balances[msg.sender] >= x);"
    checked = f"function f(uint x) public {{ {check} _take(msg.sender, x); }}"
    fixed = "function f() public { _take(msg.sender, price); }"
    assert flagged(helper + open_) == ["balances[who] -= v;"]
    assert flagged(helper + checked) == []
    assert flagged(helper + fixed) == []
    assert flagged(helper) == []


def test_recursion_ends() -> None:
    code = "function f(uint n) public returns (uint) {\nreturn n * f(n + 1);\n}"
    assert flagged(code) == ["return n * f(n + 1);"]


def test_owner_is_not_a_stranger() -> None:
    gate = "modifier onlyOwner() { require(msg.sender == owner); _; }\n"
    add = "total += x;"
    assert flagged(f"{gate}function f(uint x) public onlyOwner {{\n{add}\n}}") == []
    assert flagged(f"function f(uint x) public {{\nrequire(msg.sender == owner); {add}\n}}") == []
    # A gate that lets everybody in does not count.
    fake = "modifier onlyOwner() { require(owner != address(0)); _; }\n"
    assert flagged(f"{fake}function f(uint x) public onlyOwner {{\n{add}\n}}") == [add]


def test_functions_without_a_visibility_are_public_before_0_5() -> None:
    assert flagged("function f(uint x) {\ntotal += x;\n}", "^0.4.11") == ["total += x;"]
    # Only the deployer runs the constructor.
    assert flagged("function C(uint x) {\ntotal += x;\n}", "^0.4.11") == []


def test_ignore_directive() -> None:
    code = "function f(uint x) public {\n// sibaudit:ignore-next-line\ntotal += x;\n}"
    assert flagged(code) == []


def test_batch_overflow() -> None:
    """BEC, 2018: 2 receivers times 2**255 is an amount of zero that passes every check."""
    code = """
    function batchTransfer(address[] memory to, uint256 value) public returns (bool) {
        uint cnt = to.length;
        uint256 amount = uint256(cnt) * value;
        require(cnt > 0 && cnt <= 20);
        require(value > 0 && balances[msg.sender] >= amount);
        balances[msg.sender] = balances[msg.sender].sub(amount);
        for (uint i = 0; i < cnt; i++) {
            balances[to[i]] = balances[to[i]].add(value);
        }
        return true;
    }"""
    assert flagged(code) == ["uint256 amount = uint256(cnt) * value;"]


def test_code_that_cannot_be_read_costs_one_statement() -> None:
    body = parse_body("{ a = ; b = c + 1; if (x) { } else return y; }", 0)
    assert [s.kind for s in body.inner] == ["do", "do", "if"]
    assert body.inner[1].exprs[0].text == "b=c+1"
    assert body.inner[2].inner[1].kind == "return"


@pytest.mark.parametrize(
    ("code", "kind", "text"),
    [
        ("a - b - c", "binary", "a-b-c"),
        ("x = y ? a : b", "assign", "x=y?a:b"),
        ("mapping(uint => uint) storage m = s.m", "assign", "m=s.m"),
        ("token.call.value(1 ether)(data)", "call", "token.call.value(1ether)(data)"),
        ("pool.swap{value: msg.value, gas: 5}(a)", "call", "pool.swap(a)"),
        ("pay({to: a, amount: b})", "call", "pay(a,b)"),
        ("new uint[](n)", "call", "uint[](n)"),
        ('hex"" "more"', "literal", 'hex"""more"'),
    ],
)
def test_expressions(code: str, kind: str, text: str) -> None:
    node = parse_body("{" + code + ";}", 0).inner[0].exprs[0]
    assert (node.kind, node.text) == (kind, text)
    if text == "a-b-c":
        assert node.parts[0].text == "a-b"
