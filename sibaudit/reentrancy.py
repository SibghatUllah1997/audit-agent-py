"""Checks-effects-interactions: a storage variable that is read, then only updated
after a call that can hand control to somebody else.

The question asked for each call is the one an attacker asks. When the callee
calls back in, does this function still see an old value? That needs three things in
order: the variable is read, the call goes out, the variable is written. A variable
that was already updated before the call is not stale, so it does not count.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field

from .calls import (
    iter_low_level_calls,
    match_backward,
    match_forward,
    postfix_start,
    skip_space,
    skip_space_back,
    split_commas,
)

GUARD_NAME_PATTERN = re.compile(r"non_?reentran|no_?reentran|reentrancy_?guard|mutex|^lock$", re.I)
NOT_A_TYPE = frozenset(
    "return delete emit new else throw do if while for require assert revert import using is"
    " returns public private internal external view pure constant payable virtual override"
    " memory storage calldata unchecked assembly try catch".split()
)
DECLARATION_PATTERN = re.compile(
    r"(?<![\w.$])(?P<type>[A-Za-z_$][\w$.]*|mapping\s*\([^;{}]*?\))(?P<dims>(?:\s*\[[^\]]*\])*)"
    r"\s+(?P<where>(?:(?:memory|storage|calldata|payable)\s+)*)"
    r"(?P<name>[A-Za-z_$][\w$]*)\s*(?=[;,)]|=(?!=))"
)
ASSIGN_PATTERN = re.compile(r"(?:<<|>>)=|(?<![=!<>])=(?![=>])")
STEP_PATTERN = re.compile(r"\+\+|--")
DELETE_PATTERN = re.compile(r"\bdelete\s+(?=[A-Za-z_$])")
ARRAY_CHANGE_PATTERN = re.compile(r"\.\s*(?:push|pop)\s*\(")
NAME_PATTERN = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*")
PLAIN_CALL_PATTERN = re.compile(r"(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)\s*\(")
CONDITION_PATTERN = re.compile(r"\b(?:require|assert|if)\s*\(")


@dataclass(frozen=True)
class Function:
    """One function: `start` and `end` are offsets into the source."""

    name: str
    start: int
    end: int
    modifiers: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Write:
    root: str
    start: int
    done: int
    keeps_old_value: bool
    value: str


@dataclass
class _Body:
    text: str
    # local name -> storage variable it points at, or None for a plain local
    locals: dict[str, str | None] = field(default_factory=dict)
    writes: list[_Write] = field(default_factory=list)
    # (offset where the call has happened, offset to report)
    calls: list[tuple[int, int]] = field(default_factory=list)
    helpers: list[tuple[str, int, int]] = field(default_factory=list)


def _root_of(text: str, start: int, end: int) -> tuple[str, bool]:
    """First name of an lvalue and whether it is followed by a member or an index."""
    expr = text[start:end].strip()
    match = re.match(r"[A-Za-z_$][\w$]*", expr)
    return (match.group(0), match.end() < len(expr)) if match else ("", False)


def _statement_end(text: str, index: int) -> int:
    depth = 0
    for offset in range(index, len(text)):
        char = text[offset]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                return offset
        elif char == ";" and depth == 0:
            return offset
    return len(text)


def _find_locals(text: str) -> dict[str, str | None]:
    found: dict[str, str | None] = {}
    for match in DECLARATION_PATTERN.finditer(text):
        kind = match.group("type")
        if kind in NOT_A_TYPE:
            continue
        points_at = None
        # `var acc = accounts[id]` was a storage pointer too, before 0.5
        if "storage" in match.group("where") or kind == "var":
            after = skip_space(text, match.end())
            if text.startswith("=", after):
                points_at = _root_of(text, after + 1, _statement_end(text, after + 1))[0] or None
            elif "storage" in match.group("where"):
                points_at = match.group("name")
        found[match.group("name")] = found.get(points_at or "", points_at)
    return found


def _storage_root(body: _Body, name: str, has_suffix: bool) -> str | None:
    if not name:
        return None
    if name not in body.locals:
        return name
    # Setting a pointer itself changes nothing in storage, setting its fields does.
    return body.locals[name] if has_suffix else None


def _find_writes(body: _Body) -> Iterator[_Write]:
    text = body.text

    def write(start: int, end: int, done: int, keeps: bool, value: str = "") -> Iterator[_Write]:
        root = _storage_root(body, *_root_of(text, start, end))
        if root:
            yield _Write(root, start, done, keeps, value)

    for match in ASSIGN_PATTERN.finditer(text):
        operator = match.start()
        keeps = match.group(0) != "="
        while operator > 0 and text[operator - 1] in "+-*/%|&^":
            operator -= 1
            keeps = True
        last = skip_space_back(text, operator)
        if last < 0:
            continue
        done = _statement_end(text, match.end())
        value = text[match.end() : done].strip()
        if text[last] == ")":
            opened = match_backward(text, last)
            if opened is None:
                continue
            offset = opened + 1
            for part in split_commas(text[opened + 1 : last]):
                at = text.find(part, offset) if part else offset
                yield from write(at, at + len(part), done, keeps)
                offset = at + len(part)
            continue
        yield from write(postfix_start(text, last + 1), last + 1, done, keeps, value)

    for match in STEP_PATTERN.finditer(text):
        last = skip_space_back(text, match.start())
        if last >= 0 and (text[last].isalnum() or text[last] in "_$])"):
            yield from write(postfix_start(text, last + 1), last + 1, match.end(), True)
        else:
            start = skip_space(text, match.end())
            yield from write(start, _statement_end(text, start), match.end(), True)
    for match in DELETE_PATTERN.finditer(text):
        done = _statement_end(text, match.end())
        yield from write(match.end(), done, done, False)
    for match in ARRAY_CHANGE_PATTERN.finditer(text):
        yield from write(postfix_start(text, match.start()), match.start() + 1, match.end(), True)


def _hands_over_control(kind: str, is_token_method: bool) -> bool:
    if kind == "staticcall":
        return False
    # address.transfer and address.send forward 2300 gas, too little to call back and write
    return kind not in {"transfer", "send"} or is_token_method


def _read_body(text: str) -> _Body:
    opened = text.find("{")
    body = _Body(text=text, locals=_find_locals(text))
    body.writes = list(_find_writes(body))
    for call in iter_low_level_calls(text):
        if _hands_over_control(call.kind, call.is_token_method):
            body.calls.append((call.end, call.name_start))
    for match in PLAIN_CALL_PATTERN.finditer(text, max(opened, 0)):
        closed = match_forward(text, match.end() - 1)
        if closed is not None:
            body.helpers.append((match.group("name"), closed + 1, match.start()))
    return body


def _enclosing_blocks(text: str, offset: int) -> list[tuple[int, int]]:
    """Braced blocks around `offset`, innermost first, without the function body."""
    opened: list[int] = []
    for index in range(offset):
        if text[index] == "{":
            opened.append(index)
        elif text[index] == "}" and opened:
            opened.pop()
    blocks = [(start, match_forward(text, start) or len(text)) for start in opened[1:]]
    return blocks[::-1]


def _leaves_function(text: str) -> bool:
    depth = 0
    for match in re.finditer(r"[{}]|\b(?:return|revert|throw)\b", text):
        if match.group(0) == "{":
            depth += 1
        elif match.group(0) == "}":
            depth -= 1
        elif depth == 0:
            return True
    return False


def _else_end(text: str, index: int) -> int | None:
    """End of the `else` branch, with its own `else if` chain, that starts at `index`."""
    index = skip_space(text, index)
    if not re.match(r"else\b", text[index : index + 5]):
        return None
    index = skip_space(text, index + 4)
    condition = re.compile(r"if\s*(?=\()").match(text, index)
    if condition:
        index = skip_space(text, (match_forward(text, condition.end()) or index) + 1)
    end = match_forward(text, index) if text.startswith("{", index) else None
    end = (_statement_end(text, index) if end is None else end) + 1
    return (_else_end(text, end) or end) if condition else end


def _can_follow(text: str, call_end: int, write_start: int) -> bool:
    """False when no single run makes the call and then reaches the write."""
    for _, end in _enclosing_blocks(text, call_end):
        if write_start < end:
            return True
        if _leaves_function(text[call_end:end]):
            return False
        branch_end = _else_end(text, end + 1)
        if branch_end is not None and write_start < branch_end:
            return False
    return True


class _Contract:
    """Follows calls to functions defined in the same file."""

    def __init__(self, bodies: dict[str, list[_Body]]) -> None:
        self.bodies = bodies

    def _reachable(self, name: str) -> list[_Body]:
        seen = {name}
        queue = [name]
        bodies: list[_Body] = []
        while queue:
            for body in self.bodies.get(queue.pop(), ()):
                bodies.append(body)
                for helper, _, _ in body.helpers:
                    if helper not in seen:
                        seen.add(helper)
                        queue.append(helper)
        return bodies

    def makes_call(self, name: str) -> bool:
        return any(body.calls for body in self._reachable(name))

    def written_by(self, name: str) -> set[str]:
        return {write.root for body in self._reachable(name) for write in body.writes}

    def read_by(self, name: str) -> set[str]:
        return {
            word
            for body in self._reachable(name)
            for word in NAME_PATTERN.findall(body.text)
            if word not in body.locals
        }


def _has_inline_lock(body: _Body, call_end: int) -> bool:
    """`require(!busy); busy = true; call; busy = false;`"""
    before = {w.root: w for w in body.writes if w.done <= call_end}
    after = {w.root: w for w in body.writes if w.done > call_end}
    for root in before.keys() & after.keys():
        on, off = before[root].value, after[root].value
        if not (on and off) or on == off or not re.fullmatch(r"\w+", on + off):
            continue
        for match in CONDITION_PATTERN.finditer(body.text, 0, before[root].start):
            closed = match_forward(body.text, match.end() - 1)
            if closed and re.search(rf"\b{re.escape(root)}\b", body.text[match.end() : closed]):
                return True
    return False


def _names_read_before(body: _Body, offset: int) -> set[str]:
    overwritten = {write.start for write in body.writes if not write.keeps_old_value}
    names: set[str] = set()
    for match in NAME_PATTERN.finditer(body.text, max(body.text.find("{"), 0), offset):
        name = match.group(0)
        if match.start() in overwritten:
            # `balances[id] = 0` overwrites, it does not look at the old value
            continue
        names.add(body.locals.get(name) or name)
    return names


def stale_state_calls(
    source: str,
    functions: Sequence[Function],
    family_of: Callable[[Function], int | str],
) -> Iterator[tuple[int, str]]:
    """Yield (offset of the call, storage variable written too late).

    `source` has comments and strings blanked. `family_of` tells which functions can
    call each other by name, so two contracts in one file are not mixed up.
    """
    bodies = [(f, _read_body(source[f.start : f.end])) for f in functions]
    families: dict[int | str, dict[str, list[_Body]]] = {}
    for function, body in bodies:
        families.setdefault(family_of(function), {}).setdefault(function.name, []).append(body)

    for function, body in bodies:
        if any(GUARD_NAME_PATTERN.search(name) for name in function.modifiers):
            continue
        contract = _Contract(families[family_of(function)])
        calls = list(body.calls)
        updates = [(write.done, write.start, write.root) for write in body.writes]
        reads: list[tuple[int, set[str]]] = []
        for helper, end, start in body.helpers:
            if helper not in contract.bodies:
                continue
            if contract.makes_call(helper):
                calls.append((end, start))
            updates.extend((end, start, root) for root in contract.written_by(helper))
            reads.append((end, contract.read_by(helper)))
        for call_end, reported in sorted(calls):
            if _has_inline_lock(body, call_end):
                continue
            seen = _names_read_before(body, call_end)
            for end, names in reads:
                if end < call_end:
                    seen |= names
            early = {root for done, _, root in updates if done < call_end}
            for done, start, root in sorted(updates):
                if done <= call_end or root not in seen or root in early:
                    continue
                if _can_follow(body.text, call_end, start):
                    yield function.start + reported, root
                    break
