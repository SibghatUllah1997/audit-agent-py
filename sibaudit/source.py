"""Strip Solidity comments once, so every rule reads the same source.

Line count is preserved so findings still point at the original line. String
literals stay, including a `//` or `/*` that sits inside quotes (a URL, for
example). `code_only_lines` also blanks string interiors, and that is the view
rules get by default. Only a rule that has to read a literal gets the other one.
"""

from __future__ import annotations


def without_comments(lines: list[str]) -> list[str]:
    """Blank line and block comments, keeping string literals and line count."""
    return _mask(lines, drop_strings=False)


def code_only_lines(lines: list[str]) -> list[str]:
    """Blank comments and string interiors, keeping quotes and line count."""
    return _mask(lines, drop_strings=True)


def _mask(lines: list[str], *, drop_strings: bool) -> list[str]:
    out: list[str] = []
    in_block = False
    for line in lines:
        chars: list[str] = []
        i = 0
        quote = ""
        while i < len(line):
            char = line[i]
            nxt = line[i + 1] if i + 1 < len(line) else ""
            if in_block:
                if char == "*" and nxt == "/":
                    in_block = False
                    i += 2
                else:
                    i += 1
                continue
            if quote:
                if drop_strings:
                    if char == "\\":
                        i += 2
                        continue
                    if char == quote:
                        quote = ""
                        chars.append(char)
                    i += 1
                    continue
                chars.append(char)
                if char == "\\":
                    if nxt:
                        chars.append(nxt)
                        i += 2
                    else:
                        i += 1
                    continue
                if char == quote:
                    quote = ""
                i += 1
                continue
            if char == "/" and nxt == "/":
                break
            if char == "/" and nxt == "*":
                in_block = True
                i += 2
                if "*/" in line[i:]:
                    # `uint/* wei */x` is two words, not `uintx`.
                    chars.append(" ")
                continue
            if char in {'"', "'"}:
                quote = char
            chars.append(char)
            i += 1
        if quote and drop_strings:
            # Not valid Solidity, but the next line is still code.
            chars.append(quote)
        out.append("".join(chars))
    return out
