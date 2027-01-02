"""A small tree of the statements and expressions in one Solidity function body.

Enough to follow a value through a function: which side of an operator it is on,
which branch it is in, and what was required before it. It reads source that has its
comments and strings blanked. Code it cannot read is skipped up to the next `;`, so an
odd line costs one statement and not the whole function.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field

TOKEN_PATTERN = re.compile(
    r"0[xX][0-9a-fA-F_]+|(?:\d[\d_]*)?\.?\d[\d_]*(?:[eE]-?\d+)?|[A-Za-z_$][\w$]*"
    r"|\"[^\"\n]*\"|'[^'\n]*'"
    r"|>>>=|>>=|<<=|>>>|\*\*|=>|==|!=|<=|>=|&&|\|\||\+\+|--|<<|>>|->|:="
    r"|[+\-*/%&|^]=|[^\s\w]"
)
BINARY_LEVEL = {
    op: level
    for level, ops in enumerate(
        (
            ("||",),
            ("&&",),
            ("==", "!="),
            ("<", ">", "<=", ">="),
            ("|",),
            ("^",),
            ("&",),
            ("<<", ">>", ">>>"),
            ("+", "-"),
            ("*", "/", "%"),
            ("**",),
        )
    )
    for op in ops
}
ASSIGN = frozenset({"=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "<<=", ">>=", ">>>="})
COMPARE = frozenset({"==", "!=", "<", ">", "<=", ">="})
NOT_A_NAME = frozenset(
    "if else for while do return returns break continue throw emit try catch assembly"
    " unchecked delete new is".split()
)


class _Unreadable(Exception):
    pass


@dataclass(frozen=True)
class Token:
    text: str
    start: int
    end: int

    @property
    def is_name(self) -> bool:
        return self.text[0].isalpha() or self.text[0] in "_$"


@dataclass
class Node:
    """`kind` is name, literal, member, index, call, unary, binary, assign, choice or tuple.

    `text` is the code without spaces, so two nodes that read the same place compare equal.
    `start` is where the operator of a binary or an assignment is, else where the node begins.
    """

    kind: str
    text: str
    start: int
    op: str = ""
    parts: list[Node] = field(default_factory=list)
    # the type written in front of a name that is declared here
    declared: str = ""

    def walk(self) -> Iterator[Node]:
        yield self
        for part in self.parts:
            yield from part.walk()

    @property
    def root(self) -> str:
        """`order` for `order.items[i]`, "" for anything that is not a place."""
        node = self
        while node.kind in {"member", "index"}:
            node = node.parts[0]
        return node.text if node.kind == "name" else ""

    @property
    def called(self) -> str:
        """Last name of what a call runs: `add` for `x.add(y)`."""
        if self.kind != "call":
            return ""
        target = self.parts[0]
        return target.op if target.kind == "member" else target.text


@dataclass
class Statement:
    """`kind` is block, if, loop, return, leave, or do for a plain expression."""

    kind: str
    exprs: list[Node] = field(default_factory=list)
    # a block holds its statements, an `if` its two branches, a loop its body
    inner: list[Statement] = field(default_factory=list)


class _Parser:
    def __init__(self, text: str, start: int) -> None:
        self.tokens = [Token(m[0], m.start(), m.end()) for m in TOKEN_PATTERN.finditer(text, start)]
        self.at = 0

    def peek(self, ahead: int = 0) -> str:
        index = self.at + ahead
        return self.tokens[index].text if index < len(self.tokens) else ""

    def take(self, expected: str = "") -> Token:
        if self.at >= len(self.tokens) or (expected and self.peek() != expected):
            raise _Unreadable
        self.at += 1
        return self.tokens[self.at - 1]

    def accept(self, text: str) -> bool:
        if self.peek() != text:
            return False
        self.at += 1
        return True

    # statements

    def block(self) -> Statement:
        self.take("{")
        found = Statement("block")
        while self.peek() and self.peek() != "}":
            found.inner.append(self.statement())
        self.accept("}")
        return found

    def statement(self) -> Statement:
        before = self.at
        try:
            return self._statement()
        except _Unreadable:
            self.at = before
            self._skip_statement()
            return Statement("do")

    def _skip_statement(self) -> None:
        depth = 0
        while self.at < len(self.tokens):
            text = self.peek()
            if text == "}" and depth == 0:
                return
            self.at += 1
            if text in {"(", "[", "{"}:
                depth += 1
            elif text in {")", "]", "}"}:
                depth -= 1
            if depth <= 0 and text in {";", "}"}:
                return

    def _statement(self) -> Statement:
        head = self.peek()
        if head == "{":
            return self.block()
        if self.accept(";"):
            return Statement("do")
        if head == "unchecked" and self.peek(1) == "{":
            self.take()
            return self.block()
        if head == "assembly":
            while self.peek() != "{":
                self.take()
            self._skip_statement()
            return Statement("do")
        if self.accept("if"):
            self.take("(")
            condition = self.expression()
            self.take(")")
            branches = [self.statement()]
            if self.accept("else"):
                branches.append(self.statement())
            return Statement("if", [condition], branches)
        if self.accept("while"):
            self.take("(")
            condition = self.expression()
            self.take(")")
            return Statement("loop", [condition], [self.statement()])
        if self.accept("do"):
            body = self.statement()
            self.take("while")
            self.expression()
            self.accept(";")
            return Statement("block", [], [body])
        if self.accept("for"):
            return self._for()
        if self.accept("try"):
            return self._try()
        if head in {"return", "throw", "break", "continue"}:
            self.take()
            exprs = [] if self.peek() == ";" else [self.expression()]
            self.take(";")
            return Statement("return" if head == "return" else "leave", exprs)
        if head == "emit" or (head == "delete" and self.tokens[self.at + 1].is_name):
            self.take()
        if head == "var" and self.peek(1) == "(":
            self.take()
        expr = self.expression()
        self.take(";")
        reverts = expr.kind == "call" and expr.parts[0].text in {"revert", "selfdestruct"}
        return Statement("leave" if reverts else "do", [expr])

    def _for(self) -> Statement:
        self.take("(")
        before = Statement("do") if self.accept(";") else self._statement()
        condition = [] if self.peek() == ";" else [self.expression()]
        self.take(";")
        step = [] if self.peek() == ")" else [self.expression()]
        self.take(")")
        body = self.statement()
        body = Statement("block", [], [body, Statement("do", step)])
        return Statement("block", [], [before, Statement("loop", condition, [body])])

    def _try(self) -> Statement:
        tried = Statement("do", [self.expression()])
        found = Statement("block", [], [tried])
        always = Node("literal", "", 0)
        while True:
            while self.peek() != "{":
                self.take()
            found.inner.append(Statement("if", [always], [self.block()]))
            if not self.accept("catch"):
                return found

    # expressions

    def expression(self) -> Node:
        left = self._choice()
        operator = self.peek()
        if operator in ASSIGN:
            token = self.take()
            right = self.expression()
            return self._join("assign", token, left, right)
        return left

    def _join(self, kind: str, token: Token, left: Node, right: Node) -> Node:
        text = f"{left.text}{token.text}{right.text}"
        return Node(kind, text, token.start, token.text, [left, right])

    def _choice(self) -> Node:
        condition = self._binary(0)
        if self.peek() != "?":
            return condition
        token = self.take()
        yes = self.expression()
        self.take(":")
        no = self.expression()
        text = f"{condition.text}?{yes.text}:{no.text}"
        return Node("choice", text, token.start, "?", [condition, yes, no])

    def _binary(self, level: int) -> Node:
        left = self._unary()
        while (found := BINARY_LEVEL.get(self.peek(), -1)) >= level:
            token = self.take()
            right = self._binary(found + 1)
            left = self._join("binary", token, left, right)
        return left

    def _unary(self) -> Node:
        if self.peek() in {"!", "-", "+", "~", "++", "--"}:
            token = self.take()
            inner = self._unary()
            return Node("unary", token.text + inner.text, token.start, token.text, [inner])
        self.accept("new")
        return self._postfix()

    def _postfix(self) -> Node:
        node = self._primary()
        while True:
            text = self.peek()
            if text == ".":
                self.take()
                name = self.take()
                if not name.is_name:
                    raise _Unreadable
                node = Node("member", f"{node.text}.{name.text}", node.start, name.text, [node])
            elif text == "[":
                self.take()
                inside = [] if self.peek() == "]" else self._list("]", colons=True)
                self.take("]")
                listed = ":".join(part.text for part in inside)
                node = Node("index", f"{node.text}[{listed}]", node.start, "[]", [node, *inside])
            elif text == "(":
                self.take()
                passed = self._arguments()
                listed = ",".join(part.text for part in passed)
                node = Node("call", f"{node.text}({listed})", node.start, "()", [node, *passed])
            elif text == "{" and self.peek(2) == ":":
                # call options: `{value: amount}` are evaluated but not passed
                self.take()
                for option in self._named():
                    node = Node(node.kind, node.text, node.start, node.op, [*node.parts, option])
                self.take("}")
            elif text in {"++", "--"}:
                token = self.take()
                node = Node("unary", node.text + text, token.start, text, [node])
            elif text[:1] in {'"', "'"}:  # `hex"00ff"`, and "one" "two"
                node = Node("literal", node.text + self.take().text, node.start)
            elif self.at < len(self.tokens) and self.tokens[self.at].is_name:
                if text in NOT_A_NAME:
                    return node
                word = self.take()
                if node.kind == "literal":  # `7 days`
                    node = Node("literal", node.text + word.text, node.start)
                else:  # `uint256 total`, `Order storage order`
                    kind = f"{node.declared} {node.text}".strip()
                    node = Node("name", word.text, word.start, declared=kind)
            else:
                return node

    def _arguments(self) -> list[Node]:
        if self.accept("{"):
            found = self._named()
            self.take("}")
        else:
            found = [] if self.peek() == ")" else self._list(")")
        self.take(")")
        return found

    def _named(self) -> list[Node]:
        found: list[Node] = []
        while self.peek() != "}":
            self.take()
            self.take(":")
            found.append(self.expression())
            if not self.accept(","):
                break
        return found

    def _list(self, closing: str, *, colons: bool = False) -> list[Node]:
        found: list[Node] = []
        while True:
            if self.peek() not in {",", closing, ":"}:
                found.append(self.expression())
            if not (self.accept(",") or (colons and self.accept(":"))):
                return found

    def _primary(self) -> Node:
        token = self.take()
        if token.text == "(":
            inside = [] if self.peek() == ")" else self._list(")")
            self.take(")")
            if len(inside) == 1:
                return inside[0]
            text = "(" + ",".join(part.text for part in inside) + ")"
            return Node("tuple", text, token.start, "()", inside)
        if token.text == "[":
            inside = [] if self.peek() == "]" else self._list("]")
            self.take("]")
            text = "[" + ",".join(part.text for part in inside) + "]"
            return Node("tuple", text, token.start, "[]", inside)
        if token.text == "mapping" and self.peek() == "(":
            depth = 0
            while True:
                text = self.take().text
                depth += (text == "(") - (text == ")")
                if depth == 0:
                    return Node("name", "mapping", token.start)
        if token.is_name and token.text not in NOT_A_NAME:
            return Node("name", token.text, token.start)
        if token.text[0].isdigit() or token.text[0] in "\"'." and len(token.text) > 1:
            return Node("literal", token.text, token.start)
        raise _Unreadable


def parse_body(text: str, opened: int) -> Statement:
    """Read the block whose `{` is at `opened`. Offsets in the tree are offsets into `text`."""
    return _Parser(text, opened).block()
