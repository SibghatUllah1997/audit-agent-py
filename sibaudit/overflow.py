"""Overflow before Solidity 0.8: arithmetic that a caller can push past the limits.

Nearly every line of an old contract does arithmetic, and nearly none of it can wrap.
What matters is whether someone outside picks one of the numbers and nothing holds that
number back. So each function a stranger can call is walked from the top, in order,
keeping track of which values come from the caller and what has been required of them:

- `require(balance >= amount)` makes `balance - amount` safe and holds `amount` down
- `require(sum >= amount)` after `sum = held + amount` catches the overflow itself
- SafeMath, and a token transfer of the same amount, revert on a number that is too big

Values are followed into internal functions of the same file.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass, field

from .access import FUNDS_PATTERN, Routine
from .calls import match_forward, split_commas
from .syntax import COMPARE, Node, Statement, parse_body

# How much a caller decides about a value.
NOTHING = 0
WITHIN_LIMITS = 1  # picked by the caller, but something keeps it from being huge
ANYTHING = 2

INTEGER_PATTERN = re.compile(r"u?int(?P<bits>\d*)")
NOT_A_NUMBER_PATTERN = re.compile(r"(?:address|bool|string|bytes\d*|byte)(?:\[.*)?")
SAFE_SUB = frozenset({"sub", "safeSub", "ssub", "subtract"})
SAFE_ADD = frozenset({"add", "safeAdd", "sadd", "plus"})
SAFE_MATH = SAFE_SUB | SAFE_ADD | {"mul", "safeMul", "smul", "div", "safeDiv", "times"}
MOVES_TOKENS = frozenset({"transferFrom", "safeTransferFrom", "_burn", "burn", "burnFrom"})
REQUIRE = frozenset({"require", "assert"})
CONSTANT_PATTERN = re.compile(r"[A-Z][A-Z0-9_]*|now|block\.\w+")
TOTAL_PATTERN = re.compile(r"_?total\w*|\w*supply", re.IGNORECASE)
MAX_CALLS = 200


@dataclass
class _Function:
    item: Routine
    params: list[tuple[str, str]]  # (type, name)
    body: Statement


@dataclass
class _Operation:
    """Arithmetic that may wrap, and the values from the caller that could make it."""

    offset: int
    op: str
    operands: tuple[str, ...]
    result: str
    picked: frozenset[str]


@dataclass
class _Known:
    """What holds at one point of a function."""

    level: dict[str, int] = field(default_factory=dict)
    bits: dict[str, int] = field(default_factory=dict)
    # local name -> the place it was copied from
    same: dict[str, str] = field(default_factory=dict)
    # local name -> what its value is a share of, by a division or a subtraction
    share_of: dict[str, set[str]] = field(default_factory=dict)
    limited: set[str] = field(default_factory=set)
    # held down by a fixed number, or by how much ether there is
    small: set[str] = field(default_factory=lambda: {"msg.value"})
    # no more than one account has
    owned: set[str] = field(default_factory=set)
    # what a value is at least
    floor: dict[str, int] = field(default_factory=dict)
    # checked before this function was called, against something not visible here
    vouched: set[str] = field(default_factory=set)
    at_most: set[tuple[str, str]] = field(default_factory=set)
    sums_checked: set[frozenset[str]] = field(default_factory=set)
    found: list[_Operation] = field(default_factory=list)

    def branch(self) -> _Known:
        return _Known(
            dict(self.level),
            dict(self.bits),
            dict(self.same),
            {name: set(whole) for name, whole in self.share_of.items()},
            set(self.limited),
            set(self.small),
            set(self.owned),
            dict(self.floor),
            set(self.vouched),
            set(self.at_most),
            set(self.sums_checked),
        )

    def keep_common(self, other: _Known) -> None:
        """Code after a branch knows only what holds with and without it."""
        self.same = dict(self.same.items() & other.same.items())
        self.share_of = {k: v for k, v in self.share_of.items() if other.share_of.get(k) == v}
        self.floor = dict(self.floor.items() & other.floor.items())
        self.limited &= other.limited
        self.small &= other.small
        self.owned &= other.owned
        self.at_most &= other.at_most
        self.sums_checked &= other.sums_checked

    def forget(self, name: str, *, grew: bool = False) -> None:
        """`name` has a new value, so nothing said about the old one holds.

        When it only `grew`, what fit in it before still does.
        """
        about = re.compile(rf"(?<![\w$.]){re.escape(name)}(?![\w$])")
        self.same = {k: v for k, v in self.same.items() if k != name and not about.search(v)}
        self.share_of.pop(name, None)
        self.at_most = {
            (low, high)
            for low, high in self.at_most
            if not about.search(low) and (grew or not about.search(high))
        }
        self.floor = {text: n for text, n in self.floor.items() if not about.search(text)}
        self.sums_checked = {s for s in self.sums_checked if not any(about.search(t) for t in s)}
        self.limited = {text for text in self.limited if not about.search(text)}
        self.small = {text for text in self.small if not about.search(text)}
        self.owned = {text for text in self.owned if not about.search(text)}


def _parts(condition: Node, holds: bool) -> Iterator[tuple[Node, bool]]:
    """Every comparison that must be `holds` for the whole condition to be."""
    while condition.kind == "unary" and condition.op == "!":
        condition, holds = condition.parts[0], not holds
    if condition.op == ("&&" if holds else "||"):
        for part in condition.parts:
            yield from _parts(part, holds)
    else:
        yield condition, holds


def _number(node: Node) -> int | None:
    return int(node.text) if node.kind == "literal" and node.text.isdigit() else None


def _leaves(statement: Statement) -> bool:
    if statement.kind == "block":
        return bool(statement.inner) and _leaves(statement.inner[-1])
    if statement.kind == "if" and len(statement.inner) == 2:
        return all(_leaves(branch) for branch in statement.inner)
    if statement.kind == "do" and statement.exprs:
        # before 0.4.22 `assert(false)` or a bare `revert` was all there was
        return statement.exprs[0].text in {"assert(false)", "require(false)"}
    return statement.kind in {"return", "leave"}


class _Walk:
    """One function, entered with known levels for its parameters."""

    def __init__(self, family: _Family, function: _Function, levels: tuple[int, ...]) -> None:
        self.family = family
        self.function = function
        self.known = _Known()
        for (kind, name), level in zip(function.params, levels, strict=True):
            self.known.level[name] = level
            if match := INTEGER_PATTERN.fullmatch(kind):
                self.known.bits[name] = int(match["bits"] or 256)
            if not function.item.is_entry and level == WITHIN_LIMITS:
                self.known.vouched.add(name)

    def run(self) -> list[_Operation]:
        self.visit(self.function.body)
        return self.known.found

    # values

    def place(self, node: Node) -> str:
        """The text of a place, with a local that only copies another one replaced."""
        root = node.root
        if root in self.known.same:
            return self.known.same[root] + node.text[len(root) :]
        return node.text

    def level(self, node: Node) -> int:
        if node.kind in {"name", "member", "index"}:
            if node.text == "msg.value":
                return WITHIN_LIMITS
            if node.op in {"length", "balance"}:
                return NOTHING
            level = self.known.level.get(node.root, NOTHING)
            held = node.text in self.known.limited or self.place(node) in self.known.limited
            return min(level, WITHIN_LIMITS) if held else level
        if node.kind == "call":
            if INTEGER_PATTERN.fullmatch(node.called) and len(node.parts) == 2:
                return self.level(node.parts[1])
            if node.called in SAFE_MATH:
                inputs = [*node.parts[0].parts, *node.parts[1:]]
                return min(max(map(self.level, inputs), default=NOTHING), WITHIN_LIMITS)
            return NOTHING
        if node.kind == "choice":
            return max(self.level(part) for part in node.parts[1:])
        if node.kind == "unary":
            return self.level(node.parts[0])
        if node.kind == "binary":
            left, right = node.parts
            if node.op in {"+", "-", "*"}:
                return max(self.level(left), self.level(right))
            if node.op in {"/", ">>"}:
                return min(self.level(left), WITHIN_LIMITS)
        return NOTHING

    def type_bits(self, node: Node) -> int:
        """Width of the type the value has, 0 for a literal that takes any type."""
        if node.kind == "literal":
            return 0
        if node.kind == "call" and (match := INTEGER_PATTERN.fullmatch(node.called)):
            return int(match["bits"] or 256)
        if node.kind in {"binary", "choice"}:
            return max(self.type_bits(part) for part in node.parts[-2:])
        if node.kind == "unary":
            return self.type_bits(node.parts[0])
        if node.kind == "name" and node.text in self.known.bits:
            return self.known.bits[node.text]
        name = node.op if node.kind == "member" else node.root
        return self.family.declared_bits(name)

    def value_bits(self, node: Node) -> int:
        """How big the value itself can be: `uint256(x)` of a `uint8` stays below 256."""
        if node.kind == "call" and INTEGER_PATTERN.fullmatch(node.called) and len(node.parts) == 2:
            return min(self.value_bits(node.parts[1]), self.type_bits(node))
        return self.type_bits(node)

    def picked(self, node: Node) -> set[str]:
        """The places in an operand that carry what the caller chose."""
        if node.kind in {"name", "member", "index"}:
            return {self.place(node)} if self.level(node) else set()
        inside = node.parts[1:] if node.kind in {"call", "choice"} else node.parts
        return set().union(*(self.picked(part) for part in inside)) if inside else set()

    # conditions

    def learn(self, condition: Node, holds: bool) -> None:
        for part, true in _parts(condition, holds):
            if part.op == "||" and true:
                # `require(a == 0 || c / a == b)`
                for side in part.parts:
                    self._learn_division(side)
            if part.kind != "binary" or part.op not in COMPARE:
                continue
            left, right = part.parts
            operator = part.op
            if not true:
                operator = {"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}[
                    operator
                ]
            if operator == "==":
                self._learn_division(part)
                self._learn_order(left, right)
                self._learn_order(right, left)
            elif operator == "!=":
                self._learn_not(left, right)
                self._learn_not(right, left)
            elif operator in {"<", "<="}:
                self._learn_order(left, right, strict=operator == "<")
            elif operator in {">", ">="}:
                self._learn_order(right, left, strict=operator == ">")

    def _learn_not(self, node: Node, other: Node) -> None:
        """`n != 0`, and after that `n != 1`, raise what `n` is at least."""
        place = self.place(node)
        if _number(other) == self.known.floor.get(place, 0):
            self.known.floor[place] = self.known.floor.get(place, 0) + 1

    def _learn_division(self, part: Node) -> None:
        """`c / a == b` is how a product is checked."""
        if part.op != "==":
            return
        for divided, other in (part.parts, part.parts[::-1]):
            if divided.op != "/":
                continue
            product, by = (self.place(side) for side in divided.parts)
            pair = {by, self.place(other)}
            self._settle(lambda op, p=product, q=pair: op.op == "*" and p == op.result)
            self._settle(lambda op, q=pair: op.op == "*" and q == set(op.operands))

    def _learn_order(self, low: Node, high: Node, *, strict: bool = False) -> None:
        """`low <= high` holds, or `low < high`."""
        if (number := _number(low)) is not None:
            place = self.place(high)
            self.known.floor[place] = max(self.known.floor.get(place, 0), number + strict)
        for total, part, op in ((high, low, "+"), (low, high, "-")):
            # `a + b >= a`, `a - b <= a`, or the same with the result in a variable
            operands = (
                {self.place(side) for side in total.parts} if total.op == op else set[str]()
            )
            wanted, result = self.place(part), self.place(total)
            if operands and wanted in operands:
                self.known.sums_checked.add(frozenset(operands))
                self._settle(
                    lambda found, o=operands, sign=op: found.op == sign and set(found.operands) == o
                )
            self._settle(
                lambda found, r=result, w=wanted, sign=op: found.op == sign
                and found.result == r
                and w in found.operands
            )
        self.known.at_most.add((self.place(low), self.place(high)))
        if low.op == "+":
            for side in low.parts:
                self.known.at_most.add((self.place(side), self.place(high)))
        if self.level(high) == ANYTHING:
            return
        for side in self._summands(low):
            self._hold_down(side, high)

    def _summands(self, node: Node) -> Iterator[Node]:
        if node.kind == "call" and node.called in SAFE_ADD:
            for part in [*node.parts[0].parts, *node.parts[1:]]:
                yield from self._summands(part)
        elif node.kind == "call" and INTEGER_PATTERN.fullmatch(node.called):
            for part in node.parts[1:]:
                yield from self._summands(part)
        elif node.root:
            yield node

    def _is_constant(self, node: Node) -> bool:
        return node.kind == "literal" or bool(CONSTANT_PATTERN.fullmatch(node.text))

    def _hold_down(self, node: Node, limit: Node | None = None) -> None:
        if not self.level(node):
            return
        place = self.place(node)
        self.known.limited |= {place, node.text}
        if limit and self._is_constant(limit):
            self.known.small |= {place, node.text}
        if limit and FUNDS_PATTERN.search(self.place(limit)):
            self.known.owned |= {place, node.text}
        # A later check reverts what was added before it, too.
        limited = self.known.limited
        self._settle(lambda found: found.op == "+" and found.picked <= limited)

    def _settle(self, is_fine: Callable[[_Operation], bool]) -> None:
        self.known.found = [found for found in self.known.found if not is_fine(found)]

    def _is_at_most(self, low: str, high: str) -> bool:
        reached, todo = {low}, [low]
        while todo:
            now = todo.pop()
            if now == high:
                return True
            new = {big for small, big in self.known.at_most if small == now} - reached
            reached |= new
            todo.extend(new)
        return False

    # arithmetic

    def _can_wrap(self, op: str, left: Node, right: Node) -> bool:
        sides = (left, right)
        levels = [self.level(side) for side in sides]
        texts = [self.place(side) for side in sides]
        if op == "-":
            return self._can_go_below_zero(left, right, levels, texts)
        if frozenset(texts) in self.known.sums_checked and op == "+":
            return False
        width = max(map(self.type_bits, sides)) or 256
        if op == "+":
            return any(
                level == ANYTHING and self.value_bits(side) >= width
                for level, side in zip(levels, sides, strict=True)
            )
        if max(levels) == NOTHING:
            return False
        if all(levels):
            return max(levels) == ANYTHING and sum(map(self.value_bits, sides)) > width
        side, other = (left, right) if levels[0] else (right, left)
        if self.level(side) == WITHIN_LIMITS:
            # A limit in tokens says little about `amount * price`, a fixed one does.
            if self.picked(side) <= self.known.small or self._is_constant(other) or not side.root:
                return False
        return self.value_bits(side) > width // 2

    def _can_go_below_zero(
        self, left: Node, right: Node, levels: list[int], texts: list[str]
    ) -> bool:
        if max(levels) == NOTHING or self._is_at_most(texts[1], texts[0]):
            return False
        number = _number(right)
        if number is not None and number <= self.known.floor.get(texts[0], 0):
            return False
        if texts[1] in self.known.owned and TOTAL_PATTERN.fullmatch(left.text):
            return False  # what one account holds is part of the supply
        if self.picked(left) | self.picked(right) <= self.known.vouched:
            return False
        if right.kind == "binary" and right.op in {"/", "%"}:
            whole = {self.place(node) for node in right.walk()}
        else:
            whole = self.known.share_of.get(right.root, set())
        # `amount - fee` where the fee is a share of the amount
        if texts[0] in whole or left.text in whole:
            return False
        # Sending too little ether is easy, sending more than any balance is not.
        return texts[1] != "msg.value" or levels[0] > NOTHING

    def compute(self, node: Node, op: str, left: Node, right: Node, result: str) -> None:
        if _number(right) == (1 if op == "*" else 0):
            return
        if left.kind == right.kind == "literal" or not self._can_wrap(op, left, right):
            return
        operands = (self.place(left), self.place(right))
        picked = frozenset(self.picked(left) | self.picked(right))
        self.known.found.append(_Operation(node.start, op, operands, result, picked))

    def evaluate(self, node: Node, result: str = "") -> None:
        """Look at the arithmetic in an expression, innermost first."""
        if node.kind == "assign":
            self._assign(node)
            return
        if node.kind == "index":
            self.evaluate(node.parts[0])  # an index past the end reverts
            return
        if node.op in {"&&", "||", "?"}:
            self.evaluate(node.parts[0])
            for number, part in enumerate(node.parts[1:]):
                outer = self.known
                self.known = outer.branch()
                self.learn(node.parts[0], (node.op != "||") == (number == 0))
                self.evaluate(part)
                outer.found += self.known.found
                self.known = outer
            return
        for part in node.parts:
            self.evaluate(part)
        if node.kind == "binary" and node.op in {"+", "-", "*"}:
            self.compute(node, node.op, *node.parts, result or node.text)
        elif node.kind == "call":
            self._call(node)

    def _call(self, node: Node) -> None:
        passed = node.parts[1:]
        if node.called in REQUIRE and passed:
            self.learn(passed[0], True)
            return
        if passed and (node.called in SAFE_SUB or node.called in MOVES_TOKENS):
            whole = node.parts[0].parts or passed[:-1]
            self._hold_down(passed[-1], whole[0] if node.called in SAFE_SUB and whole else None)
        if node.parts[0].kind == "name":
            levels = tuple(self.level(part) for part in passed)
            self.family.enter(self.function, node, levels)

    def _assign(self, node: Node) -> None:
        target, value = node.parts
        self.evaluate(target)
        self.evaluate(value, result=self.place(target) if node.op == "=" else "")
        places = target.parts if target.kind == "tuple" else [target]
        if node.op in {"+=", "-=", "*="}:
            self.compute(node, node.op[0], target, value, self.place(target))
        level, place, root = self.level(value), self.place(value), value.root
        shares = {
            text
            for whole in value.walk()
            if whole.op == "/" or whole.called in {"div", "safeDiv"}
            for part in whole.walk()
            for text in (self.place(part), part.text)
        }
        if value.op == "-":  # what is left of it, once the subtraction itself is fine
            shares |= {self.place(value.parts[0]), value.parts[0].text}
        bits = self.type_bits(value)
        is_small = self.picked(value) <= self.known.small
        for written in places:
            name = written.root
            if not name:
                continue
            is_local = bool(written.declared) or name in self.known.level
            self.known.forget(name, grew=node.op == "+=")
            if written.kind != "name" or not is_local:
                continue
            if node.op != "=":
                level = max(level, self.known.level.get(name, NOTHING))
            self.known.level[name] = level if target is written else NOTHING
            declared = INTEGER_PATTERN.fullmatch(written.declared)
            if declared:
                self.known.bits[name] = int(declared["bits"] or 256)
            elif name not in self.known.bits:
                self.known.bits[name] = bits or 256
            if node.op == "=" and root and root != name:
                self.known.same[name] = place
            if shares:
                self.known.share_of[name] = shares
            if level and is_small and node.op == "=":
                self.known.small.add(name)

    # statements

    def visit(self, statement: Statement) -> None:
        if statement.kind == "block":
            for inner in statement.inner:
                self.visit(inner)
            return
        for expr in statement.exprs:
            self.evaluate(expr)
        if statement.kind not in {"if", "loop"}:
            return
        condition = statement.exprs[0] if statement.exprs else None
        before = self.known
        ends: list[_Known] = []
        for number, inner in enumerate(statement.inner):
            self.known = before.branch()
            if condition:
                self.learn(condition, number == 0)
            self.visit(inner)
            ends.append(self.known)
        self.known = before
        for end, inner in zip(ends, statement.inner, strict=True):
            before.found += end.found
            if not _leaves(inner):
                before.keep_common(end)
                for name, level in end.level.items():
                    if level > before.level.get(name, -1):
                        before.level[name] = level
        if statement.kind != "if" or not condition:
            return
        if _leaves(statement.inner[0]):
            self.learn(condition, False)
        elif len(statement.inner) == 2 and _leaves(statement.inner[1]):
            self.learn(condition, True)


class _Family:
    """Functions of contracts that inherit from each other in one file."""

    def __init__(
        self,
        source: str,
        items: Iterable[Routine],
        is_restricted: Callable[[int, int], bool],
    ) -> None:
        self.source = source
        self.functions = [_read(source, item) for item in items]
        self.by_name: dict[str, list[_Function]] = {}
        for function in self.functions:
            self.by_name.setdefault(function.item.name, []).append(function)
        self.is_restricted = is_restricted
        self.todo: list[tuple[_Function, tuple[int, ...]]] = []
        self.seen: set[tuple[int, tuple[int, ...]]] = set()
        self._declared: dict[str, int] = {}

    def declared_bits(self, name: str) -> int:
        """Width of a state variable, mapping value or struct field, 256 when not known."""
        if name not in self._declared:
            words = r"(?:\s+(?:public|private|internal|constant))*"
            found = re.findall(
                rf"\bu?int(\d*)\s*\)*(?:\[[^\]]*\])*{words}\s+{re.escape(name)}\s*[;=,)]",
                self.source,
            )
            self._declared[name] = max((int(bits or 256) for bits in found), default=256)
        return self._declared[name]

    def enter(self, caller: _Function, call: Node, levels: tuple[int, ...]) -> None:
        if not any(levels) or self.is_restricted(caller.item.start, call.start):
            return
        for function in self.by_name.get(call.called, ()):
            key = (id(function), levels)
            if len(levels) != len(function.params) or key in self.seen:
                continue
            self.seen.add(key)
            self.todo.append((function, levels))

    def run(self) -> Iterator[int]:
        for function in self.functions:
            if function.item.is_entry:
                levels = tuple(
                    NOTHING if NOT_A_NUMBER_PATTERN.fullmatch(kind) else ANYTHING
                    for kind, _ in function.params
                )
                self.todo.append((function, levels))
        for _ in range(MAX_CALLS + len(self.functions)):
            if not self.todo:
                return
            function, levels = self.todo.pop()
            for found in _Walk(self, function, levels).run():
                if not self.is_restricted(function.item.start, found.offset):
                    yield found.offset


def _read(source: str, item: Routine) -> _Function:
    # Cut behind the function only, so offsets stay offsets into the source.
    text = source[: item.end]
    named = re.compile(rf"\bfunction\s+{re.escape(item.name)}\s*(?=\()").search(text, item.start)
    listed = named.end() if named else text.find("(", item.start)
    closed = match_forward(text, listed) or listed
    params: list[tuple[str, str]] = []
    for part in split_commas(text[listed + 1 : closed]):
        words = part.split()
        if words:
            params.append((words[0], words[-1] if len(words) > 1 else ""))
    opened = text.find("{", closed)
    return _Function(item, params, parse_body(text, opened))


def arithmetic_open_to_callers(
    source: str,
    items: Sequence[Routine],
    family_of: Callable[[Routine], str],
    is_restricted: Callable[[int, int], bool],
) -> list[int]:
    """Offsets of operators that a caller can make wrap.

    `is_restricted(function start, offset)` tells whether only some callers, such as the
    owner, get to that offset.
    """
    groups: dict[str, list[Routine]] = {}
    for item in items:
        groups.setdefault(family_of(item), []).append(item)
    found: set[int] = set()
    for members in groups.values():
        found.update(_Family(source, members, is_restricted).run())
    return sorted(found)
