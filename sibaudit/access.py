"""Access control: a change only an owner should make, in a function anyone can call.

A modifier is worth what it does, not what it is called. So for every sensitive step
the question is which condition on the caller has to hold to get there. The condition
may sit in the function, in a modifier, or in a function either of them calls. A name
such as `onlyOwner` is believed only when its code can't be found.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field, replace

from .calls import (
    iter_low_level_calls,
    match_forward,
    skip_space,
    split_commas,
)
from .reentrancy import (
    Body,
    Write,
    enclosing_blocks,
    leaves_function,
    read_body,
    statement_end,
)

PRIVILEGED_NAMES = frozenset(
    "setowner transferownership renounceownership changeowner setadmin mint burn pause unpause"
    " kill destroy nuke upgradeto upgrade initialize init sweep withdrawall setprice"
    " setfee".split()
)
# Believed without reading the code, because the code is in another file.
TRUSTED_MODIFIER_PATTERN = re.compile(
    r"only[A-Z_]?\w*|restricted|auth|authorized|requiresAuth|(?:re)?initializer", re.ASCII
)
TRUSTED_CHECK_PATTERN = re.compile(
    r"_?(?:check|only|require|enforce|assert|auth|authorize|ensure|validate)\w*", re.IGNORECASE
)
ROLE_WORD_PATTERN = re.compile(
    r"owner|role|admin|auth|govern|caller|sender|operator|minter|guardian|keeper|access|permission",
    re.IGNORECASE,
)
TRUSTED_QUESTION_PATTERN = re.compile(
    r"_?(?:hasRole|hasAnyRole|isOwner|isAdmin|isAuthorized|isGovernor)", re.IGNORECASE
)
FUNDS_PATTERN = re.compile(
    r"balance|deposit|stake|share|credit|allowance|contribution|invest|holder", re.IGNORECASE
)
OWNER_NAME_PATTERN = re.compile(r"(?:_|m_|s_)?(?:owners?|contractOwner)", re.IGNORECASE)
SENDER_PATTERN = re.compile(r"\bmsg\s*\.\s*sender\b|(?<![\w.])_msgSender\s*\(\s*\)")
# The signer of a message is checked instead of the caller.
SIGNER_PATTERN = re.compile(
    r"\b(?:ecrecover|recover|tryRecover|isValidSignature\w*|checkSignatures|verify\w*)\s*\("
)
ASSEMBLY_PATTERN = re.compile(r"\bassembly\b[^{;]*(?=\{)")
DESTRUCT_PATTERN = re.compile(r"(?<![\w.$])(?:selfdestruct|suicide)\s*\(")
IF_PATTERN = re.compile(r"\bif\s*(?=\()")
REQUIRE_PATTERN = re.compile(r"(?<![\w.$])(?:require|assert)\s*(?=\()")
CALL_PATTERN = re.compile(r"(?<![\w$.])(?P<name>[A-Za-z_$][\w$]*)\s*(?=\()")
MEMBER_CALL_PATTERN = re.compile(r"\.\s*(?P<name>[A-Za-z_$][\w$]*)\s*(?=\()")
EVENT_PATTERN = re.compile(r"\bemit\s+[^;]*;")
COMPARE_PATTERN = re.compile(r"==|!=|<=|>=|(?<!<)<(?!<)|(?<!>)>(?!>)")
CODE_CHECK_PATTERN = re.compile(r"\.\s*code(?:hash)?\b|\bisContract\b|\bextcodesize\b")
PLACEHOLDER_PATTERN = re.compile(r"(?<![\w$])_\s*;")
ZERO_PATTERN = re.compile(r"(?:0|0x0+|false|address\s*\(\s*(?:0|0x0+)\s*\)|bytes32\s*\(\s*0\s*\))")
MINT_PATTERN = re.compile(r"_*(?:safe)?mint|if$|require$|balanceOf$", re.IGNORECASE)
PAYS_PATTERN = re.compile(r"\bmsg\s*\.\s*value\b")
OWN_TOKENS_PATTERN = re.compile(r"\b_?burn\s*\(\s*address\s*\(\s*this\s*\)")
MAX_DEPTH = 8


@dataclass(frozen=True)
class Routine:
    """A function or modifier: `start` and `end` are offsets into the source."""

    name: str
    start: int
    end: int
    modifiers: tuple[str, ...] = ()
    is_modifier: bool = False
    is_entry: bool = False


@dataclass
class _Code:
    item: Routine
    text: str
    body: Body
    opened: int
    params: list[str] = field(default_factory=list)
    # local name -> the expression it was first set to, or what a caller passed for it
    values: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> tuple[Routine, tuple[str, ...]]:
        passed = tuple(f"{name}={self.values.get(name, '')}" for name in self.params)
        return self.item, passed


@dataclass(frozen=True)
class _Check:
    """A condition on the caller that holds anywhere in `start`..`end`."""

    start: int
    end: int


def _strip(text: str) -> str:
    text = text.strip()
    while text.startswith("(") and match_forward(text, 0) == len(text) - 1:
        text = text[1:-1].strip()
    return text


def _split_logic(text: str) -> list[str]:
    parts: list[str] = []
    depth = start = index = 0
    while index < len(text):
        char = text[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif depth == 0 and text[index : index + 2] in {"&&", "||"}:
            parts.append(text[start:index])
            start = index = index + 2
            continue
        index += 1
    parts.append(text[start:])
    return [_strip(part) for part in parts]


def _split_compare(text: str) -> tuple[str, str, str] | None:
    depth = 0
    for index, char in enumerate(text):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif depth == 0 and (match := COMPARE_PATTERN.match(text, index)):
            return _strip(text[:index]), match.group(0), _strip(text[match.end() :])
    return None


def _lvalue(text: str, start: int) -> tuple[str, str]:
    """First name of the thing assigned at `start`, and the members and indexes after it."""
    match = re.compile(r"[A-Za-z_$][\w$]*").match(text, start)
    if not match:
        return "", ""
    end = match.end()
    while True:
        at = skip_space(text, end)
        if text.startswith("[", at):
            closed = match_forward(text, at)
            if closed is None:
                break
            end = closed + 1
        elif member := re.compile(r"\.\s*[A-Za-z_$][\w$]*").match(text, at):
            end = member.end()
        else:
            break
    return match.group(0), re.sub(r"\s+", "", text[match.end() : end])


class _Family:
    """The functions and modifiers of contracts that inherit from each other in one file."""

    def __init__(self, items: list[_Code], contracts: str) -> None:
        self.source = contracts
        self.codes = items
        self.functions: dict[str, list[_Code]] = {}
        self.modifiers: dict[str, list[_Code]] = {}
        for code in items:
            group = self.modifiers if code.item.is_modifier else self.functions
            group.setdefault(code.item.name, []).append(code)
        self._checks: dict[object, list[_Check]] = {}
        self._reads_sender: dict[object, bool] = {}
        self._busy: set[object] = set()
        self.trusted_by = self._variables_compared_with_sender()

    def _with_arguments(self, known: list[_Code], passed: str, code: _Code) -> list[_Code]:
        """`known` as called from `code`, so `_checkRole(role, msg.sender)` is understood."""
        arguments = split_commas(passed) if passed.strip() else []
        called = [c for c in known if len(c.params) == len(arguments)] or known
        bound: list[_Code] = []
        for target in called:
            values = dict(target.values)
            for name, argument in zip(target.params, arguments, strict=False):
                if self._is_sender(argument, code):
                    values[name] = "msg.sender"
                elif self._depends_on_sender(argument, code):
                    values[name] = "known[msg.sender]"
            bound.append(replace(target, values=values))
        return bound

    # who is the caller

    def _is_sender(self, text: str, code: _Code, depth: int = 0) -> bool:
        text = _strip(text)
        cast = re.fullmatch(r"(?:payable|address|uint|uint256|uint160)\s*\((.*)\)", text, re.S)
        if cast:
            return self._is_sender(cast.group(1), code, depth)
        if SENDER_PATTERN.fullmatch(text):
            return True
        value = code.values.get(text)
        return value is not None and depth < MAX_DEPTH and self._is_sender(value, code, depth + 1)

    def _depends_on_sender(self, text: str, code: _Code, depth: int = 0) -> bool:
        if SENDER_PATTERN.search(text) or SIGNER_PATTERN.search(text):
            return True
        if depth >= MAX_DEPTH:
            return False
        for name in set(re.findall(r"(?<![\w$.])[A-Za-z_$][\w$]*", text)):
            value = code.values.get(name)
            if value is not None and self._depends_on_sender(value, code, depth + 1):
                return True
        for match in CALL_PATTERN.finditer(text):
            name = match.group("name")
            if TRUSTED_QUESTION_PATTERN.fullmatch(name) and name not in self.functions:
                return True
            known = self.functions.get(name, ())
            if any(self._body_reads_sender(c) for c in known):
                return True
        return False

    def _body_reads_sender(self, code: _Code) -> bool:
        key = code.key
        if key not in self._reads_sender:
            self._reads_sender[key] = False  # a function that calls itself
            self._reads_sender[key] = self._depends_on_sender(code.text[code.opened :], code)
        return self._reads_sender[key]

    # what a condition says about the caller

    def _restricts(self, condition: str, holds: bool, code: _Code, depth: int = 0) -> bool:
        """True when `condition` being `holds` lets only some callers through."""
        parts = _split_logic(_strip(condition))
        if "true" in parts:
            return False
        if len(parts) > 1:
            return any(self._restricts(part, holds, code, depth) for part in parts)
        text = parts[0]
        while text.startswith("!") and not text.startswith("!="):
            holds = not holds
            text = _strip(text[1:])
        if len(_split_logic(text)) > 1:
            return self._restricts(text, holds, code, depth)
        value = code.values.get(text)
        if value is not None and depth < MAX_DEPTH and not self._is_sender(text, code):
            return self._restricts(value, holds, code, depth + 1)
        if CODE_CHECK_PATTERN.search(text) or not self._depends_on_sender(text, code):
            return False
        compared = _split_compare(text)
        if compared is None:
            return holds and not self._is_sender(text, code)
        left, operator, right = compared
        if operator in {"==", "!="}:
            wanted = holds == (operator == "==")
            for side, other in ((left, right), (right, left)):
                if self._is_sender(side, code):
                    return (
                        wanted
                        and not self._is_sender(other, code)
                        and not re.fullmatch(r"tx\s*\.\s*origin", other)
                    )
            if ZERO_PATTERN.fullmatch(left) or ZERO_PATTERN.fullmatch(right):
                # `wards[msg.sender] != 0` lets members in, `== 0` keeps them out
                # and a recovered signer that is not zero can still be anyone.
                signer = any(SIGNER_PATTERN.search(code.values.get(x, x)) for x in (left, right))
                return not wanted and not FUNDS_PATTERN.search(text) and not signer
            return wanted
        return not FUNDS_PATTERN.search(text)

    # where a check holds

    def _scope(self, code: _Code, at: int) -> tuple[int, int]:
        """A check protects what follows in its own block."""
        blocks = enclosing_blocks(code.text, at)
        return (at, blocks[0][1] if blocks else len(code.text))

    def checks(self, code: _Code) -> list[_Check]:
        key = code.key
        if key in self._busy:
            return []
        if key not in self._checks:
            self._busy.add(key)
            self._checks[key] = list(self._find_checks(code))
            self._busy.discard(key)
        return self._checks[key]

    def _find_checks(self, code: _Code) -> Iterator[_Check]:
        text = code.text
        for match in REQUIRE_PATTERN.finditer(text, code.opened):
            closed = match_forward(text, match.end())
            if closed is None:
                continue
            condition = split_commas(text[match.end() + 1 : closed])[0]
            if self._restricts(condition, True, code):
                # It reverts what came before it too.
                blocks = enclosing_blocks(text, match.start())
                yield _Check(*(blocks[0] if blocks else (0, len(text))))
        for match in IF_PATTERN.finditer(text, code.opened):
            closed = match_forward(text, match.end())
            if closed is None:
                continue
            condition = text[match.end() + 1 : closed]
            begin = skip_space(text, closed + 1)
            end = match_forward(text, begin) if text.startswith("{", begin) else None
            end = statement_end(text, begin) if end is None else end
            if self._restricts(condition, True, code):
                yield _Check(begin, end)
            branch = text[begin : end + 1].strip("{} \t\n")
            if leaves_function(branch) and self._restricts(condition, False, code):
                yield _Check(*self._scope(code, match.start()))
        for match in CALL_PATTERN.finditer(text, code.opened):
            closed = match_forward(text, match.end())
            if closed is not None and self._is_checking_call(
                match.group("name"), text[match.end() + 1 : closed], code
            ):
                yield _Check(*self._scope(code, match.start()))
        for match in MEMBER_CALL_PATTERN.finditer(text, code.opened):
            closed = match_forward(text, match.end())
            if (
                closed is not None
                and TRUSTED_CHECK_PATTERN.fullmatch(match.group("name"))
                and (
                    ROLE_WORD_PATTERN.search(match.group("name"))
                    or self._depends_on_sender(text[match.end() : closed], code)
                )
            ):
                # `manager.checkRole(ROLE, msg.sender)` reverts in another contract
                yield _Check(*self._scope(code, match.start()))
        for match in ASSEMBLY_PATTERN.finditer(text, code.opened):
            closed = match_forward(text, match.end())
            block = text[match.end() : closed or match.end()]
            if re.search(r"\bcaller\s*\(\s*\)", block) and re.search(r"\brevert\s*\(", block):
                yield _Check(*self._scope(code, match.start()))

    def _is_checking_call(self, name: str, passed: str, caller: _Code) -> bool:
        known = self.functions.get(name)
        if known is None:
            return bool(TRUSTED_CHECK_PATTERN.fullmatch(name) and ROLE_WORD_PATTERN.search(name))
        # A bare `return` only leaves the helper, so the check has to revert.
        return any(
            self.is_protected(code, len(code.text) - 1) and not self._may_return_early(code)
            for code in self._with_arguments(known, passed, caller)
        )

    def _may_return_early(self, code: _Code) -> bool:
        return bool(re.search(r"\breturn\s*;", code.text))

    def _modifier_checks(self, name: str, caller: _Code) -> bool:
        known = self.modifiers.get(name)
        if known is None:
            return bool(TRUSTED_MODIFIER_PATTERN.fullmatch(name))
        header = caller.text[: caller.opened]
        used = re.search(rf"(?<![\w$.]){re.escape(name)}\s*(?=\()", header)
        closed = match_forward(header, used.end()) if used else None
        passed = header[used.end() + 1 : closed] if used and closed else ""
        for code in self._with_arguments(known, passed, caller):
            spots = [m.start() for m in PLACEHOLDER_PATTERN.finditer(code.text, code.opened)]
            if all(self.is_protected(code, spot) for spot in spots):
                return True
            if TRUSTED_MODIFIER_PATTERN.fullmatch(name) and self._asks_elsewhere(code):
                return True
        return False

    def _asks_elsewhere(self, code: _Code, depth: int = 0) -> bool:
        """The caller is handed to another contract, which may well say no."""
        for match in MEMBER_CALL_PATTERN.finditer(code.text, code.opened):
            closed = match_forward(code.text, match.end())
            if closed is not None and self._depends_on_sender(
                code.text[match.end() + 1 : closed], code
            ):
                return True
        if depth >= MAX_DEPTH:
            return False
        for match in CALL_PATTERN.finditer(code.text, code.opened):
            closed = match_forward(code.text, match.end())
            known = self.functions.get(match.group("name"), [])
            passed = code.text[match.end() + 1 : closed] if closed else ""
            if any(
                self._asks_elsewhere(target, depth + 1)
                for target in self._with_arguments(known, passed, code)
            ):
                return True
        return False

    def is_protected(self, code: _Code, spot: int) -> bool:
        if any(check.start <= spot <= check.end for check in self.checks(code)):
            return True
        return any(self._modifier_checks(name, code) for name in code.item.modifiers)

    def runs_once(self, code: _Code) -> bool:
        """`require(owner == address(0))` or `require(!ready)`, for a variable it then sets."""
        written = {write.root for write in self._all_writes(code)}
        places = [code, *(m for name in code.item.modifiers for m in self.modifiers.get(name, ()))]
        for place in places:
            for write in place.body.writes:
                # `$._initialized = 1` in namespaced storage counts by its member
                name, rest = _lvalue(place.text, write.start)
                written |= {write.root, name + rest}
        return any(
            not written.isdisjoint(self._unset_names(condition, holds, place))
            for place in places
            for condition, holds in self._conditions(place)
        )

    def _unset_names(
        self, condition: str, holds: bool, code: _Code, depth: int = 0
    ) -> Iterator[str]:
        """What has no value yet when `condition` is `holds`, also through a local."""
        for part in _split_logic(_strip(condition)):
            name = _name_if_unset(part, holds)
            if name:
                yield name.partition(".")[0]
                yield name
            plain = part.lstrip("!").strip()
            for local, wanted in ((plain, holds != part.startswith("!")), (name, False)):
                value = code.values.get(local) if local else None
                if value is None or depth >= MAX_DEPTH:
                    continue
                if re.fullmatch(r"[\w$]+(?:\s*\.\s*[\w$]+)+", value) and not wanted:
                    yield re.sub(r"\s", "", value)  # a local copy of the variable
                else:
                    yield from self._unset_names(value, wanted, code, depth + 1)

    def _conditions(self, code: _Code) -> Iterator[tuple[str, bool]]:
        text = code.text
        for match in REQUIRE_PATTERN.finditer(text, code.opened):
            closed = match_forward(text, match.end())
            if closed is not None:
                yield split_commas(text[match.end() + 1 : closed])[0], True
        for match in IF_PATTERN.finditer(text, code.opened):
            closed = match_forward(text, match.end())
            if closed is None:
                continue
            begin = skip_space(text, closed + 1)
            end = match_forward(text, begin) if text.startswith("{", begin) else None
            end = statement_end(text, begin) if end is None else end
            leaves = leaves_function(text[begin : end + 1].strip("{} \t\n"))
            yield text[match.end() + 1 : closed], not leaves

    def _all_writes(self, code: _Code, seen: frozenset[int] = frozenset()) -> Iterator[Write]:
        yield from code.body.writes
        for name, _, _ in code.body.helpers:
            for helper in self.functions.get(name, ()):
                if id(helper) not in seen and helper is not code:
                    yield from self._all_writes(helper, seen | {id(code)})

    # what needs protecting

    def _variables_compared_with_sender(self) -> set[str]:
        """Plain address variables that decide who may call something."""
        found: set[str] = set()
        for code in self.codes:
            for condition, holds in self._conditions(code):
                for part in _split_logic(_strip(condition)):
                    compared = _split_compare(part)
                    if not compared or (compared[1] == "==") != holds:
                        continue
                    left, _, right = compared
                    for side, other in ((left, right), (right, left)):
                        if self._is_sender(side, code) and other not in code.body.locals:
                            found.add(other)
        declared = r"(?<![\w$.])address\s+(?:(?:payable|public|private|internal)\s+)*{}\s*[;=]"
        return {
            name
            for name in found
            if re.fullmatch(r"[A-Za-z_$][\w$]*", name)
            and re.search(declared.format(re.escape(name)), self.source)
        }

    def _takes_ownership(self, code: _Code, write: Write) -> bool:
        name, rest = _lvalue(code.text, write.start)
        if not name:
            return False
        if not rest:
            return bool(OWNER_NAME_PATTERN.fullmatch(name)) or name in self.trusted_by
        if rest.startswith("["):
            # `_owners[tokenId] = to` in an ERC-721 says who owns a token
            by_id = rf"mapping\s*\(\s*u?int\d*\b[^;]*\b{re.escape(name)}\s*;"
            return bool(
                OWNER_NAME_PATTERN.fullmatch(name)
                and "." not in rest
                and not self._depends_on_sender(rest, code)
                and not re.search(by_id, self.source)
            )
        # `$._owner = next` in namespaced storage
        return "[" not in rest and bool(OWNER_NAME_PATTERN.fullmatch(rest.rsplit(".", 1)[-1]))

    def sensitive_steps(self, code: _Code, seen: frozenset[int] = frozenset()) -> Iterator[int]:
        """Offsets in `code` of steps that end the contract or hand it to somebody."""
        text = code.text
        for match in DESTRUCT_PATTERN.finditer(text, code.opened):
            yield match.start()
        pays = bool(PAYS_PATTERN.search(text))
        for write in code.body.writes:
            # Outbidding the last buyer is open to anyone who pays.
            if self._takes_ownership(code, write) and not pays:
                yield write.start
        if not seen:
            for call in iter_low_level_calls(text):
                target = re.sub(r"\s", "", text[call.receiver_start : call.name_start])
                # A multicall into its own functions still meets the checks they have.
                if call.kind in {"delegatecall", "callcode"} and target != "address(this).":
                    yield call.name_start
        for name, _, start in code.body.helpers:
            for helper in self.functions.get(name, ()):
                if id(helper) in seen or helper is code or helper.item.name == "constructor":
                    continue
                inside = self.sensitive_steps(helper, seen | {id(code)})
                if any(not self.is_protected(helper, spot) for spot in inside):
                    yield start
                    break

    def acts_for_caller(self, code: _Code) -> bool:
        """`burn` of the caller's own tokens, or a `mint` the caller pays for."""
        text = EVENT_PATTERN.sub("", code.text[code.opened :])
        name = code.item.name.lower()
        if name in {"burn", "destroy"}:
            return self._depends_on_sender(text, code) or bool(OWN_TOKENS_PATTERN.search(text))
        if name != "mint":
            return False
        if PAYS_PATTERN.search(text):
            return True
        for match in re.finditer(r"([A-Za-z_$][\w$]*)\s*(?=\()", text):
            closed = match_forward(text, match.end())
            if (
                closed is not None
                and not MINT_PATTERN.match(match.group(1))
                and self._depends_on_sender(text[match.end() + 1 : closed], code)
            ):
                return True
        return False


def _name_if_unset(text: str, holds: bool) -> str:
    """`owner` for a condition that is met only while `owner` has no value yet."""
    while text.startswith("!") and not text.startswith("!="):
        holds = not holds
        text = _strip(text[1:])
    compared = _split_compare(text)
    if compared is None:
        unset = not holds
    else:
        left, operator, right = compared
        if not ZERO_PATTERN.fullmatch(right):
            return ""
        text = left
        unset = holds if operator == "==" else not holds
        if operator not in {"==", "!=", ">"}:
            return ""
    is_place = re.fullmatch(r"[A-Za-z_$][\w$]*(?:\s*\.\s*[\w$]+)*", text)
    return re.sub(r"\s", "", text) if is_place and unset else ""


def _read(source: str, item: Routine) -> _Code:
    text = source[item.start : item.end]
    # The first and last line may hold other code too.
    named = re.escape(item.name)
    start = re.search(rf"\b(?:function|modifier)\s+{named}(?![\w$])", text)
    start = start or re.search(rf"\b{named}\s*\(", text)
    begin = start.start() if start else 0
    opened = max(text.find("{", begin), 0)
    closed = match_forward(text, opened)
    text = " " * begin + text[begin : len(text) if closed is None else closed + 1]
    listed = text.find("(", begin, opened)
    end = match_forward(text, listed) if listed >= 0 else None
    params = [part.split()[-1] for part in split_commas(text[listed + 1 : end or 0]) if part]
    body = read_body(text)
    code = _Code(item, text, body, opened, params)
    for name in body.locals:
        match = re.search(rf"(?<![\w$.]){re.escape(name)}\s*=(?!=)", text[code.opened :])
        if match:
            at = code.opened + match.end()
            code.values[name] = text[at : statement_end(text, at)].strip()
    return code


def open_to_anyone(
    source: str,
    items: Sequence[Routine],
    family_of: Callable[[Routine], int | str],
) -> Iterator[tuple[int, str]]:
    """Yield (offset of the function, modifier that looked like a check or "").

    `source` has comments and strings blanked. `family_of` tells which functions and
    modifiers can see each other, so two contracts in one file are not mixed up.
    """
    groups: dict[int | str, list[_Code]] = {}
    for item in items:
        groups.setdefault(family_of(item), []).append(_read(source, item))
    for codes in groups.values():
        family = _Family(codes, source)
        for code in codes:
            if not code.item.is_entry:
                continue
            steps = list(family.sensitive_steps(code))
            by_name = code.item.name.lower() in PRIVILEGED_NAMES and not steps
            if by_name:
                steps = [write.start for write in code.body.writes]
                steps += [start for _, _, start in code.body.helpers]
                steps += [call.name_start for call in iter_low_level_calls(code.text)]
                if family.acts_for_caller(code):
                    continue
            if all(family.is_protected(code, step) for step in steps) or family.runs_once(code):
                continue
            fake = next(
                (
                    name
                    for name in code.item.modifiers
                    if name in family.modifiers and TRUSTED_MODIFIER_PATTERN.fullmatch(name)
                ),
                "",
            )
            yield code.item.start, fake


def caller_restrictions(
    source: str,
    items: Sequence[Routine],
    family_of: Callable[[Routine], int | str],
) -> Callable[[int, int], bool]:
    """Answer "does only a chosen caller get to this offset?" for any function in `items`.

    The answer takes the offset where the function starts and the offset asked about.
    """
    families: dict[int | str, list[_Code]] = {}
    for item in items:
        families.setdefault(family_of(item), []).append(_read(source, item))
    known = {
        code.item.start: (family, code)
        for codes in families.values()
        for family in [_Family(codes, source)]
        for code in codes
    }

    def is_restricted(start: int, offset: int) -> bool:
        family, code = known[start]
        return family.is_protected(code, offset - code.item.start)

    return is_restricted
