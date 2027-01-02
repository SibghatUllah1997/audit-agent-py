"""Base contracts that live in another file.

A check in `Ownable.sol` protects the contract that inherits from it, and a reentrancy
guard in a base guards it too. So before the rules run, the code of every base contract
that an import brings in is put behind the file's own lines. Findings in that part are
dropped: they belong to the other file.

Imports are found the way Foundry and Hardhat find them: next to the file, by a
remapping, and in `node_modules` and `lib`. Nothing is downloaded. An import that is not
there is left out, and a rule then knows as much as it did without it.
"""

from __future__ import annotations

import hashlib
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from .calls import match_forward
from .source import code_only_lines, without_comments

IMPORT_PATTERN = re.compile(
    r"^[ \t]*import\b(?P<names>[^;\"']*)[\"'](?P<path>[^\"'\n]+)[\"'](?P<alias>[^;]*);", re.M
)
CONTRACT_PATTERN = re.compile(
    r"\b(?:abstract\s+)?(?P<kind>contract|interface|library)\s+(?P<name>[A-Za-z_$][\w$]*)"
    r"\s*(?:is\b(?P<bases>[^{;]*))?(?=\{)"
)
NAME_PATTERN = re.compile(r"[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)?")
ROOT_MARKERS = (
    "foundry.toml",
    "remappings.txt",
    "hardhat.config.js",
    "hardhat.config.ts",
    "package.json",
    ".git",
)
MAX_BASES = 64


@dataclass(frozen=True)
class _Contract:
    name: str
    kind: str
    bases: tuple[str, ...]
    text: str


@dataclass
class _File:
    path: Path
    digest: str
    contracts: dict[str, _Contract] = field(default_factory=dict)
    # (path as written, local name -> name over there or None for everything, module alias)
    imports: list[tuple[str, dict[str, str] | None, str]] = field(default_factory=list)


@dataclass(frozen=True)
class Bases:
    """Lines to put behind a file, and the state of every file they depend on."""

    lines: tuple[str, ...] = ()
    # path -> sha256 of its bytes, or "" for a file that was looked for and is not there
    depends_on: dict[str, str] = field(default_factory=dict)


def file_digest(path: str | Path) -> str:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return ""


def _base_names(text: str | None) -> Iterator[str]:
    """`A, lib.B, C(1)` without the arguments of a constructor."""
    depth = 0
    plain = []
    for char in text or "":
        depth += char == "("
        if depth == 0:
            plain.append(char)
        depth -= char == ")"
    for part in "".join(plain).split(","):
        if match := NAME_PATTERN.search(part):
            yield re.sub(r"\s", "", match.group(0))


def _read(path: Path, digest: str, content: str) -> _File:
    raw = content.splitlines()
    code = "\n".join(code_only_lines(raw))
    found = _File(path, digest)
    for match in CONTRACT_PATTERN.finditer(code):
        closed = match_forward(code, match.end())
        text = code[match.start() : len(code) if closed is None else closed + 1]
        bases = tuple(_base_names(match["bases"]))
        contract = _Contract(match["name"], match["kind"], bases, text)
        found.contracts.setdefault(contract.name, contract)
    for match in IMPORT_PATTERN.finditer("\n".join(without_comments(raw))):
        names: dict[str, str] | None = None
        alias = re.search(r"\bas\s+([\w$]+)", match["alias"] + match["names"].partition("{")[0])
        listed = re.search(r"\{([^}]*)\}", match["names"])
        if listed:
            names = {}
            alias = None
            for item in listed.group(1).split(","):
                words = item.split()
                if words:
                    names[words[-1]] = words[0]
        found.imports.append((match["path"], names, alias.group(1) if alias else ""))
    return found


class Imports:
    """Looks up base contracts. Keep one for a whole scan: it reads each file once."""

    def __init__(self) -> None:
        self._files: dict[Path, _File | None] = {}
        self._remappings: dict[Path, list[tuple[str, str]]] = {}
        self._digests: dict[str, str] = {}
        self._seen: dict[str, str] = {}

    def bases_for(self, file_path: Path, content: str) -> Bases:
        """Code of the bases, and their bases, that `content` gets from other files."""
        self._seen = {}
        own = _read(file_path, "", content)
        taken = set(own.contracts)
        lines: list[str] = []
        todo = [(own, base) for contract in own.contracts.values() for base in contract.bases]
        while todo and len(taken) < len(own.contracts) + MAX_BASES:
            file, name = todo.pop(0)
            if file is own and name in own.contracts:
                continue
            where = self._find(file, name, set())
            # `is lib.Base` is read as `is lib` by the rules
            local = name.partition(".")[0]
            if where is None or local in taken:
                continue
            home, contract = where
            taken.add(local)
            if contract.kind != "contract":
                continue
            text = contract.text
            if contract.name != local:
                text = re.sub(rf"\b{re.escape(contract.name)}\b", local, text, count=1)
            lines += ["", *text.split("\n")]
            todo += [(home, base) for base in contract.bases]
        return Bases(tuple(lines), self._seen)

    def _find(self, file: _File, name: str, visited: set[Path]) -> tuple[_File, _Contract] | None:
        """The contract that `name` means in `file`."""
        if name in file.contracts:
            return file, file.contracts[name]
        if file.path in visited:
            return None
        visited.add(file.path)
        head, _, rest = name.partition(".")
        for written, names, alias in file.imports:
            wanted = name
            if alias:
                if head != alias or not rest:
                    continue
                wanted = rest
            elif rest:
                continue
            elif names is not None:
                if name not in names:
                    continue
                wanted = names[name]
            target = self._load(file.path, written)
            if target and (found := self._find(target, wanted, visited)):
                return found
        return None

    # from the path in an import to a file

    def _load(self, importer: Path, written: str) -> _File | None:
        for path in self._candidates(importer, written):
            if path.suffix != ".sol":
                continue
            if self._digest(path):
                if path not in self._files:
                    try:
                        content = path.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        return None
                    self._files[path] = _read(path, self._digest(path), content)
                return self._files[path]
        return None

    def _digest(self, path: Path) -> str:
        """Remembers that the answer depends on this file, also when it is missing."""
        key = str(path)
        if key not in self._digests:
            self._digests[key] = file_digest(path)
        self._seen[key] = self._digests[key]
        return self._digests[key]

    def _candidates(self, importer: Path, written: str) -> Iterator[Path]:
        if written.startswith(("./", "../")):
            yield (importer.parent / written).resolve()
            return
        package, _, rest = written.partition("/")
        for root in importer.parents:
            if not any((root / marker).exists() for marker in ROOT_MARKERS):
                continue
            for prefix, target in self._remappings_of(root):
                if written.startswith(prefix):
                    yield (root / (target + written[len(prefix) :])).resolve()
            yield (root / "node_modules" / written).resolve()
            for inner in ("src", "contracts", ""):
                yield (root / "lib" / package / inner / rest).resolve()
            yield (root / written).resolve()

    def _remappings_of(self, root: Path) -> list[tuple[str, str]]:
        """`prefix=target` pairs of a project, the longest prefix first."""
        config, listed = root / "foundry.toml", root / "remappings.txt"
        found = (self._digest(config), self._digest(listed))
        if root not in self._remappings:
            pairs: list[str] = []
            if found[0]:
                try:
                    data = tomllib.loads(config.read_text(encoding="utf-8"))
                    pairs += data["profile"]["default"]["remappings"]
                except (OSError, ValueError, KeyError, TypeError):
                    pass
            if found[1]:
                try:
                    pairs += listed.read_text(encoding="utf-8", errors="ignore").splitlines()
                except OSError:
                    pass
            split = [pair.strip().partition("=") for pair in pairs if isinstance(pair, str)]
            self._remappings[root] = sorted(
                # `context:prefix=target` only differs for packages that disagree
                ((left.rpartition(":")[2], right) for left, _, right in split if left and right),
                key=lambda pair: -len(pair[0]),
            )
        return self._remappings[root]
