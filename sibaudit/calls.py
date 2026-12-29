"""Find low-level calls in Solidity source and work out what happens to their result.

Everything here takes source with comments and strings already blanked, as one
string, so a call may be split over several lines.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

CALL_NAMES = "call|delegatecall|staticcall|callcode|send|transfer"
CALL_START_PATTERN = re.compile(rf"\.\s*(?P<kind>{CALL_NAMES})\b")
# x.call.value(1 ether).gas(5000)(data), the way it was written before 0.7
LEGACY_OPTION_PATTERN = re.compile(r"\s*\.\s*(?:value|gas)\s*(?=\()")
STATEMENT_KEYWORDS = frozenset({"else", "do", "unchecked", "_"})
TYPE_KEYWORDS = frozenset({"memory", "storage", "calldata", "payable"})

_OPENERS = {"(": ")", "[": "]", "{": "}"}
_CLOSERS = {close: open_ for open_, close in _OPENERS.items()}


@dataclass(frozen=True)
class LowLevelCall:
    kind: str
    receiver_start: int
    name_start: int
    end: int
    args: str

    @property
    def is_token_method(self) -> bool:
        """`token.transfer(to, amount)` and ERC-777 `send`, not the address members."""
        return self.kind in {"send", "transfer"} and _has_top_level_comma(self.args)


def match_forward(text: str, open_index: int) -> int | None:
    """Index of the bracket that closes the one at `open_index`."""
    stack: list[str] = []
    for index in range(open_index, len(text)):
        char = text[index]
        if char in _OPENERS:
            stack.append(_OPENERS[char])
        elif char in _CLOSERS:
            if not stack or stack.pop() != char:
                return None
            if not stack:
                return index
    return None


def match_backward(text: str, close_index: int) -> int | None:
    """Index of the bracket that opens the one at `close_index`."""
    stack: list[str] = []
    for index in range(close_index, -1, -1):
        char = text[index]
        if char in _CLOSERS:
            stack.append(_CLOSERS[char])
        elif char in _OPENERS:
            if not stack or stack.pop() != char:
                return None
            if not stack:
                return index
    return None


def skip_space(text: str, index: int) -> int:
    while index < len(text) and text[index].isspace():
        index += 1
    return index


def skip_space_back(text: str, index: int) -> int:
    """Index of the last non-space character before `index`, or -1."""
    index -= 1
    while index >= 0 and text[index].isspace():
        index -= 1
    return index


def _word_start(text: str, last: int) -> int:
    while last >= 0 and (text[last].isalnum() or text[last] in "_$"):
        last -= 1
    return last + 1


def postfix_start(text: str, end: int) -> int:
    """Start of an expression such as `payable(users[id].wallet)` that ends before `end`."""
    start = end
    while True:
        last = skip_space_back(text, start)
        if last < 0:
            return start
        if text[last] in ")]":
            opened = match_backward(text, last)
            if opened is None:
                return start
            start = opened
            before = skip_space_back(text, start)
            if before >= 0 and (text[before].isalnum() or text[before] in "_$)]"):
                word = text[_word_start(text, before) : before + 1]
                if word in {"return", "if", "while", "require", "assert", "emit"}:
                    return start
                continue
        else:
            word_start = _word_start(text, last)
            if word_start > last:
                return start
            start = word_start
        before = skip_space_back(text, start)
        if before >= 0 and text[before] == ".":
            start = before
            continue
        return start


def _has_top_level_comma(text: str) -> bool:
    depth = 0
    for char in text:
        if char in _OPENERS:
            depth += 1
        elif char in _CLOSERS:
            depth -= 1
        elif char == "," and depth == 0:
            return True
    return False


def split_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for index, char in enumerate(text):
        if char in _OPENERS:
            depth += 1
        elif char in _CLOSERS:
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(text[start:index].strip())
            start = index + 1
    parts.append(text[start:].strip())
    return parts


def iter_low_level_calls(source: str) -> Iterator[LowLevelCall]:
    for match in CALL_START_PATTERN.finditer(source):
        index = match.end()
        while option := LEGACY_OPTION_PATTERN.match(source, index):
            closed = match_forward(source, option.end())
            if closed is None:
                break
            index = closed + 1
        index = skip_space(source, index)
        if source.startswith("{", index):
            closed = match_forward(source, index)
            if closed is None:
                continue
            index = skip_space(source, closed + 1)
        if not source.startswith("(", index):
            continue
        closed = match_forward(source, index)
        if closed is None:
            continue
        yield LowLevelCall(
            kind=match.group("kind"),
            receiver_start=postfix_start(source, match.start()),
            name_start=match.start("kind"),
            end=closed + 1,
            args=source[index + 1 : closed],
        )


def _starts_statement(source: str, start: int) -> bool:
    last = skip_space_back(source, start)
    if last < 0 or source[last] in ";{}":
        return True
    if source[last] == ")":
        # `if (x) target.call("");`, where the closing bracket ends the condition
        opened = match_backward(source, last)
        if opened is None:
            return False
        before = skip_space_back(source, opened)
        return source[_word_start(source, before) : before + 1] in {"if", "for", "while"}
    return source[_word_start(source, last) : last + 1] in STATEMENT_KEYWORDS


def _success_slot(source: str, call_start: int) -> str | None:
    """What the success flag is assigned to: a name, "" if it is dropped, None if not assigned."""
    last = skip_space_back(source, call_start)
    if last < 0 or source[last] != "=" or source[last - 1] in "=!<>":
        return None
    last = skip_space_back(source, last)
    if last < 0:
        return None
    if source[last] == ")":
        opened = match_backward(source, last)
        if opened is None:
            return None
        slot = split_commas(source[opened + 1 : last])[0]
    else:
        slot = source[postfix_start(source, last + 1) : last + 1]
    words = re.findall(r"[A-Za-z_$][\w$.\[\]]*", slot)
    return words[-1] if words else ""


def _is_read(text: str, name: str) -> bool:
    """True when `name` is used for more than logging it or overwriting it."""
    for match in re.finditer(rf"(?<![\w$.]){re.escape(name)}(?![\w$])", text):
        after = skip_space(text, match.end())
        if text.startswith("=", after) and not text.startswith("==", after):
            continue
        begin = max(text.rfind(char, 0, match.start()) for char in ";{}") + 1
        if re.match(r"\s*emit\b", text[begin:]):
            continue
        return True
    return False


def result_is_checked(source: str, call: LowLevelCall, scope: tuple[int, int]) -> bool:
    """True when the caller does something with the success flag of `call`.

    `scope` is the function around the call. A flag that is returned, passed on or
    tested counts, and so does one written to a named return value.
    """
    if _starts_statement(source, call.receiver_start):
        return False
    slot = _success_slot(source, call.receiver_start)
    if slot is None:
        return True
    if not slot:
        return False
    begin, end = scope
    if _is_read(source[call.end : end], slot):
        return True
    header = source[begin : source.find("{", begin, end)]
    returns = re.search(r"\breturns\s*\(([^)]*)\)", header)
    return bool(returns and re.search(rf"\b{re.escape(slot)}\b", returns.group(1)))
