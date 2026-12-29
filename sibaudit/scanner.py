from __future__ import annotations

import re
import time
import tomllib
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .cache import CachedFinding, ScanCache, content_hash
from .calls import iter_low_level_calls, result_is_checked
from .directives import parse_ignore_file
from .globs import is_selected
from .reentrancy import Function, stale_state_calls

# Basic risky patterns
TX_ORIGIN_PATTERN = re.compile(r"\btx\.origin\b")
TX_ORIGIN_COMPARE_PATTERN = re.compile(
    r"tx\.origin\s*(?:==|!=)|(?:==|!=)\s*tx\.origin"
)
TX_ORIGIN_VS_SENDER_PATTERN = re.compile(
    r"tx\.origin\s*(?:==|!=)\s*msg\.sender|msg\.sender\s*(?:==|!=)\s*tx\.origin"
)
LOW_LEVEL_CALL_PATTERN = re.compile(
    r"\.(?:call|delegatecall|staticcall|callcode)\s*\(", re.IGNORECASE
)
DELEGATECALL_PATTERN = re.compile(r"\.delegatecall\s*\(", re.IGNORECASE)
BOOL_ASSIGN_PATTERN = re.compile(
    # Matches: (bool success, ... ) = something.call(...)
    r"\(\s*bool\s+(?P<var>[A-Za-z_]\w*)\b[\s\S]*?\)\s*=.*?\.(?:call|delegatecall|staticcall|callcode)\s*\(",
    re.IGNORECASE,
)
SELFDESTRUCT_OR_SUICIDE_PATTERN = re.compile(r"\b(?:selfdestruct|suicide)\s*\(", re.IGNORECASE)
TIMESTAMP_PATTERN = re.compile(r"\b(?:block\.timestamp|now)\b")
ARITH_EXPR_PATTERN = re.compile(
    r"(?:[A-Za-z_]\w*|\d+)\s*[\+\-\*\/]\s*(?:[A-Za-z_]\w*|\d+|\()"
)
EXTERNAL_INTERACTION_PATTERN = re.compile(
    r"\.(?:call|delegatecall|callcode|transfer|send)\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
CALLABLE_START_PATTERN = re.compile(
    r"(?<![\w.])(?:function\s+(?P<func>[A-Za-z_]\w*)|(?P<ctor>constructor)|"
    r"(?P<special>receive|fallback))\s*\("
)
TYPE_START_PATTERN = re.compile(
    r"\b(?P<abstract>abstract\s+)?(?P<kind>contract|library|interface)\s+(?P<name>[A-Za-z_]\w*)"
)
VISIBILITY_PATTERN = re.compile(r"\b(external|public|internal|private)\b")
VIEW_PURE_PATTERN = re.compile(r"\b(?:view|pure)\b")
TYPE_DECL_HEAD_PATTERN = re.compile(
    r"^\s*\(?\s*(?:"
    r"bool|address(?:\s+payable)?|string(?:\s+(?:memory|calldata|storage))?|"
    r"bytes\d*|bytes(?:\s+(?:memory|calldata|storage))?|"
    r"u?int\d*|mapping\b"
    r")\b",
    re.IGNORECASE,
)
STATE_WRITE_PATTERN = re.compile(
    r"[A-Za-z_]\w*(?:\s*\[[^\]]*\])*\s*(?:\+=|-=|\*=|/=|\|=|&=|\^=|=(?!=))"
)
INCREMENT_PATTERN = re.compile(
    r"(?:\+\+|--)\s*[A-Za-z_]\w*|[A-Za-z_]\w*(?:\s*\[[^\]]*\])*\s*(?:\+\+|--)"
)
DELETE_STATE_PATTERN = re.compile(r"\bdelete\s+[A-Za-z_]\w*")
ACCESS_MODIFIER_PATTERN = re.compile(
    r"\bonly[A-Z]\w*\b|\b(?:onlyRole|restricted|auth|requiresAuth|"
    r"initializer|reinitializer)\b"
)
SENDER_GUARD_PATTERN = re.compile(
    r"require\s*\(\s*(?:msg\.sender\s*==|[A-Za-z_]\w*\s*==\s*msg\.sender)"
    r"|if\s*\(\s*msg\.sender\s*!="
    r"|\bhasRole\s*\(",
    re.IGNORECASE,
)
SENSITIVE_BODY_PATTERN = re.compile(
    r"\b(?:selfdestruct|suicide)\s*\("
    r"|(?<![A-Za-z_])owner\s*=(?!=)"
    r"|\.delegatecall\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
SENSITIVE_FUNC_NAMES = frozenset(
    {
        "setowner",
        "transferownership",
        "renounceownership",
        "mint",
        "burn",
        "pause",
        "unpause",
        "kill",
        "destroy",
        "nuke",
        "upgradeto",
        "upgrade",
        "initialize",
        "init",
        "sweep",
        "withdrawall",
        "setadmin",
        "changeowner",
        "setprice",
        "setfee",
    }
)
HEADER_SKIP_TOKENS = frozenset(
    {
        "external",
        "public",
        "internal",
        "private",
        "view",
        "pure",
        "payable",
        "virtual",
        "override",
        "returns",
        "memory",
        "calldata",
        "storage",
        "constant",
        "immutable",
        "nonpayable",
    }
)

GASPRICE_PATTERN = re.compile(r"\btx\.gasprice\b")

EVENT_DECL_PATTERN = re.compile(r"\bevent\s+(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)")
VALUE_EVENT_NAME_PATTERN = re.compile(
    r"transfer|deposit|withdraw|mint|burn|payment|purchase|bid|sale|"
    r"payout|reward|fee|donate|stake|unstake|claim",
    re.IGNORECASE,
)
ADDRESS_EVENT_NAME_PATTERN = re.compile(
    r"transfer|approval|owner|admin|operator|deposit|withdraw|mint|burn|"
    r"claim|stake|send|receive",
    re.IGNORECASE,
)
UINT_PARAM_PATTERN = re.compile(r"\bu?int(?:\d+)?\b", re.IGNORECASE)
ADDRESS_PARAM_PATTERN = re.compile(r"\baddress\b", re.IGNORECASE)
BLOCKHASH_CALL_PATTERN = re.compile(r"\b(?:blockhash|block\.blockhash)\s*\(", re.IGNORECASE)
BLOCKHASH_CURRENT_PATTERN = re.compile(
    r"\b(?:blockhash|block\.blockhash)\s*\(\s*block\.number\s*\)",
    re.IGNORECASE,
)

ASSERT_CALL_PATTERN = re.compile(r"\bassert\s*\((?P<expr>.*)\)")
USER_INPUT_PATTERN = re.compile(
    r"\bmsg\.(?:sender|value|data)\b|\btx\.origin\b|\.balance\b|\bbalanceOf\s*\("
)

ADDRESS_DECL_NO_INIT_PATTERN = re.compile(
    r"^\s*address(?:\s+payable)?"
    r"(?:\s+(?:public|private|internal|immutable|override))*"
    r"\s+(?P<name>[A-Za-z_]\w*)\s*;"
)
STRUCT_START_PATTERN = re.compile(r"\bstruct\s+[A-Za-z_]\w*\s*\{")
ASSIGN_TARGET_FMT = r"\b{name}\b(?:\s*\[[^\]]*\])*\s*(?::=|=(?!=))"
TUPLE_ASSIGN_FMT = r"\([^()]*\b{name}\b[^()]*\)\s*=(?!=)"

ADDRESS_PARAM_NAME_PATTERN = re.compile(
    r"\baddress(?:\s+payable)?(?!\s*\[)"
    r"(?:\s+(?:memory|calldata|storage))?"
    r"\s+(?P<name>[A-Za-z_]\w*)",
    re.IGNORECASE,
)
LOCAL_ADDRESS_DECL_PATTERN = re.compile(
    r"\baddress(?:\s+payable)?(?:\s+(?:memory|calldata|storage))?"
    r"\s+(?P<name>[A-Za-z_]\w*)",
    re.IGNORECASE,
)
ZERO_ADDRESS_CHECK_FMT = (
    r"(?:"
    r"{name}\s*(?:!=|==)\s*address\s*\(\s*0(?:x0+)?\s*\)"
    r"|address\s*\(\s*0(?:x0+)?\s*\)\s*(?:!=|==)\s*{name}"
    r")"
)
STORE_PARAM_FMT = (
    r"\b(?P<lhs>[A-Za-z_]\w*)\s*=(?!=)\s*"
    r"(?:(?:payable|address|[A-Z][A-Za-z0-9_]*)\s*\(\s*)?{name}\b"
)

MAGIC_LITERAL_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?P<lit>\d(?:_?\d)*(?:\.\d(?:_?\d)*)?(?:[eE]\d+)?)"
    r"(?![A-Za-z_0-9])"
)
CONSTANT_OR_IMMUTABLE_PATTERN = re.compile(r"\b(?:constant|immutable)\b", re.IGNORECASE)
ENUM_START_PATTERN = re.compile(r"\benum\s+[A-Za-z_]\w*\s*\{")
PRAGMA_OR_IMPORT_PATTERN = re.compile(r"^\s*(?:pragma|import)\b", re.IGNORECASE)
TRIVIAL_NUMBER_VALUES = frozenset({0, 1})

CTOR_LOW_LEVEL_CALL_PATTERN = re.compile(
    r"\.(?P<method>call|delegatecall|staticcall|transfer|send)\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
CTOR_CAST_CALL_PATTERN = re.compile(
    r"\b(?P<type>[A-Z]\w*)\s*\([^()]*(?:\([^()]*\)[^()]*)*\)\s*\.\s*[A-Za-z_]\w*\s*"
    r"(?:\{[^}]*\})?\s*\("
)
CTOR_THIS_CALL_PATTERN = re.compile(r"\bthis\s*\.\s*[A-Za-z_]\w*\s*\(")
CONTRACT_TYPED_NAME_PATTERN = re.compile(
    r"\b(?P<type>[A-Z]\w*)(?:\s+(?:public|private|internal|immutable|memory|calldata|storage))*"
    r"\s+(?P<name>[A-Za-z_]\w*)\s*(?=[,;)=])"
)
MEMBER_CALL_FMT = r"(?<![\w.]){name}\s*\.\s*[A-Za-z_]\w*\s*(?:\{{[^}}]*\}})?\s*\("
NON_CONTRACT_TYPES = frozenset({"Error", "Panic"})
CALL_WITH_VALUE_PATTERN = re.compile(
    r"\.\s*call\s*\{[^}]*\bvalue\s*:",
    re.IGNORECASE,
)
ETHER_SEND_PATTERN = re.compile(r"\.\s*send\s*\(")
ETHER_TRANSFER_OPEN_PATTERN = re.compile(r"\.\s*transfer\s*\(")
CONTRACT_DECL_PATTERN = re.compile(r"(?:abstract\s+)?contract\s+[A-Za-z_]\w*\b")
MODIFIER_START_PATTERN = re.compile(r"\bmodifier\s+(?P<name>[A-Za-z_]\w*)\b")
OWNER_MODIFIER_NAMES = frozenset(
    {
        "onlyowner",
        "onlyadmin",
        "onlygovernance",
        "onlyguardian",
        "onlyminter",
    }
)
MODIFIER_PLACEHOLDER_PATTERN = re.compile(r"(?<![A-Za-z0-9_])_;")
SENDER_EXPR = r"(?:msg\.sender|_msgSender\s*\(\s*\))"
SENDER_COMPARE_PATTERN = re.compile(rf"{SENDER_EXPR}\s*(?:==|!=)|(?:==|!=)\s*{SENDER_EXPR}")
SENDER_TAUTOLOGY_PATTERN = re.compile(rf"{SENDER_EXPR}\s*(?:==|!=)\s*{SENDER_EXPR}")
OWNER_HELPER_PATTERN = re.compile(
    r"\b(?:hasRole|_checkOwner|_checkRole|isOwner|_isOwner|onlyRole)\s*\("
)
TX_ORIGIN_COMPARE_IN_MOD_PATTERN = re.compile(
    r"tx\.origin\s*(?:==|!=)|(?:==|!=)\s*tx\.origin"
)
REQUIRE_TRUE_PATTERN = re.compile(r"\brequire\s*\(\s*true\s*[,)]")

REQUIRE_VAR_PATTERN_FMT = r"require\s*\(\s*{var}\s*(?:[,)])"
ASSERT_VAR_PATTERN_FMT = r"assert\s*\(\s*{var}\s*\)"
IF_NOT_VAR_PATTERN_FMT = r"if\s*\(\s*!\s*{var}\s*\)"

ECRECOVER_PATTERN = re.compile(r"\becrecover\s*\(", re.IGNORECASE)
ASSIGN_NAME_BEFORE_CALL_PATTERN = re.compile(
    r"(?:address(?:\s+payable)?\s+)?(?P<name>[A-Za-z_]\w*)\s*=\s*$",
    re.IGNORECASE,
)
NAME_COMPARE_FMT = (
    r"(?<![A-Za-z0-9_]){name}(?![A-Za-z0-9_])\s*(?:==|!=)"
    r"|(?:==|!=)\s*(?<![A-Za-z0-9_]){name}(?![A-Za-z0-9_])"
)
ASSIGN_SKIP_NAMES = frozenset(
    {
        "return",
        "require",
        "assert",
        "if",
        "else",
        "while",
        "for",
        "delete",
        "emit",
        "revert",
        "catch",
        "try",
        "bool",
        "true",
        "false",
    }
)
WS_CHARS = frozenset(" \t\r\n")


@dataclass(frozen=True)
class Finding:
    file_path: Path
    line_number: int
    code: str
    severity: str
    message: str
    line_text: str
    suggestion: str | None = None
    suggestion_source: str | None = None


@dataclass(frozen=True)
class _FunctionInfo:
    name: str
    start_line: int
    end_line: int
    header: str
    visibility: str
    modifiers: tuple[str, ...]
    is_view_or_pure: bool


@dataclass(frozen=True)
class _ContractInfo:
    name: str
    kind: str
    is_abstract: bool
    start_line: int
    end_line: int
    bases: tuple[str, ...]


@dataclass(frozen=True)
class _ModifierInfo:
    name: str
    start_line: int
    end_line: int
    header: str


FOUNDRY_CONFIG_NAME = "foundry.toml"
HARDHAT_CONFIG_NAMES = (
    "hardhat.config.js",
    "hardhat.config.ts",
    "hardhat.config.cjs",
    "hardhat.config.mjs",
    "hardhat.config.mts",
    "hardhat.config.cts",
)
DEFAULT_FOUNDRY_SRC = "src"
HARDHAT_CONTRACTS_DIR = "contracts"


def _has_solidity_files(directory: Path) -> bool:
    return any(path.is_file() for path in directory.rglob("*.sol"))


def _safe_project_child(directory: Path, rel: str) -> Path | None:
    """Resolve ``rel`` under ``directory``, or None if it would escape the project."""
    cleaned = rel.strip().replace("\\", "/").strip("/")
    if not cleaned or ".." in Path(cleaned).parts:
        return None
    candidate = (directory / cleaned).resolve()
    try:
        candidate.relative_to(directory.resolve())
    except ValueError:
        return None
    return candidate


def _foundry_src_names(directory: Path) -> tuple[str, ...]:
    path = directory / FOUNDRY_CONFIG_NAME
    if not path.is_file():
        return ()
    names = [DEFAULT_FOUNDRY_SRC]
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return tuple(names)
    profiles = data.get("profile")
    if isinstance(profiles, dict):
        default = profiles.get("default")
        if isinstance(default, dict):
            src = default.get("src")
            if isinstance(src, str) and src.strip():
                names = [src.strip()]
    return tuple(names)


def _has_hardhat_config(directory: Path) -> bool:
    return any((directory / name).is_file() for name in HARDHAT_CONFIG_NAMES)


def _layout_scan_roots(directory: Path) -> list[Path]:
    """Foundry ``src/`` and Hardhat ``contracts/`` under a project root, if they have .sol files."""
    names: list[str] = []
    if (directory / FOUNDRY_CONFIG_NAME).is_file():
        names.extend(_foundry_src_names(directory))
        if HARDHAT_CONTRACTS_DIR not in names:
            names.append(HARDHAT_CONTRACTS_DIR)
    if _has_hardhat_config(directory) and HARDHAT_CONTRACTS_DIR not in names:
        names.append(HARDHAT_CONTRACTS_DIR)
    roots: list[Path] = []
    seen: set[Path] = set()
    for name in names:
        child = _safe_project_child(directory, name)
        if child is None or not child.is_dir() or not _has_solidity_files(child):
            continue
        resolved = child.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        roots.append(child)
    return roots


def _directory_scan_roots(directory: Path, *, honor_layouts: bool) -> list[Path]:
    """Subtrees to walk for ``directory``. Layout dirs win when a project marker is present."""
    if honor_layouts:
        layouts = _layout_scan_roots(directory)
        if layouts:
            return layouts
    return [directory]


def _iter_solidity_files(
    paths: Iterable[Path],
    include: Sequence[str] | None = None,
    exclude: Sequence[str] | None = None,
) -> Iterator[Path]:
    for p in paths:
        if p.is_file() and p.suffix.lower() == ".sol":
            # A file given directly is matched by its name only.
            if is_selected(p.name, include, exclude):
                yield p
        elif p.is_dir():
            # An explicit --include glob is a request to pick files from the
            # whole tree (for example test/*), so layout discovery stays off.
            honor_layouts = not include
            for root in _directory_scan_roots(p, honor_layouts=honor_layouts):
                for sub in sorted(root.rglob("*.sol")):
                    if sub.is_file() and is_selected(
                        sub.relative_to(p).as_posix(), include, exclude
                    ):
                        yield sub


def _without_line_comment(line: str) -> str:
    idx = line.find("//")
    if idx >= 0:
        return line[:idx]
    return line


def _iter_functions(
    lines: list[str], *, include_constructors: bool = False
) -> Iterator[_FunctionInfo]:
    n = len(lines)
    i = 0
    while i < n:
        match = CALLABLE_START_PATTERN.search(_without_line_comment(lines[i]))
        if not match:
            i += 1
            continue
        name = match.group("func") or match.group("special") or "constructor"
        header_chunks: list[str] = []
        paren = 0
        seen_open_paren = False
        params_closed = False
        body_open_i: int | None = None
        is_proto = False
        j = i
        while j < n:
            piece = _without_line_comment(lines[j])
            header_chunks.append(piece)
            for ch in piece:
                if ch == "(":
                    paren += 1
                    seen_open_paren = True
                elif ch == ")":
                    paren -= 1
                    if seen_open_paren and paren == 0:
                        params_closed = True
                elif params_closed and paren == 0 and ch == "{":
                    body_open_i = j
                    break
                elif params_closed and paren == 0 and ch == ";":
                    is_proto = True
                    break
            if body_open_i is not None or is_proto:
                break
            j += 1
        if is_proto or body_open_i is None:
            i = j + 1
            continue
        brace = 0
        started = False
        end_i = body_open_i
        k = body_open_i
        while k < n:
            piece = _without_line_comment(lines[k])
            for ch in piece:
                if ch == "{":
                    brace += 1
                    started = True
                elif ch == "}":
                    brace -= 1
                    if started and brace == 0:
                        end_i = k
                        break
            if started and brace == 0:
                break
            k += 1
        header = "\n".join(header_chunks)
        vis_match = VISIBILITY_PATTERN.search(header)
        after_params = header.split(")", 1)[-1].split("{", 1)[0]
        tokens = re.findall(r"[A-Za-z_]\w*", after_params)
        if name != "constructor" or include_constructors:
            yield _FunctionInfo(
                name=name,
                start_line=i + 1,
                end_line=end_i + 1,
                header=header,
                visibility=vis_match.group(1) if vis_match else "",
                modifiers=tuple(t for t in tokens if t not in HEADER_SKIP_TOKENS),
                is_view_or_pure=bool(VIEW_PURE_PATTERN.search(header)),
            )
        i = end_i + 1


def _looks_like_state_write(line: str) -> bool:
    stripped = _without_line_comment(line).strip()
    if not stripped:
        return False
    if TYPE_DECL_HEAD_PATTERN.match(stripped):
        return False
    if DELETE_STATE_PATTERN.search(stripped):
        return True
    if INCREMENT_PATTERN.search(stripped):
        return True
    return bool(STATE_WRITE_PATTERN.search(stripped))


def _detect_tx_origin(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    severity = "MEDIUM"
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        if TX_ORIGIN_PATTERN.search(line):
            yield Finding(
                file_path=file_path,
                line_number=idx,
                code="A001",
                severity=severity,
                message="Potential risky use of tx.origin (often unsafe for auth).",
                line_text=line.rstrip(),
            )


def _detect_tx_origin_auth_comparison(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Deeper than A001: equality checks are how tx.origin is used as auth,
    # including the phishing-prone "tx.origin == msg.sender" EOA-only guard.
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        code = _without_line_comment(line)
        if not TX_ORIGIN_COMPARE_PATTERN.search(code):
            continue
        if TX_ORIGIN_VS_SENDER_PATTERN.search(code):
            message = (
                "tx.origin == msg.sender does not stop phishing; "
                "a malicious contract can still relay the call."
            )
        else:
            message = "tx.origin used in an authorization comparison; prefer msg.sender."
        yield Finding(
            file_path=file_path,
            line_number=idx,
            code="A014",
            severity="HIGH",
            message=message,
            line_text=line.rstrip(),
        )


def _is_pre_0_8_solidity(lines: list[str]) -> bool:
    pragma_re = re.compile(r"^\s*pragma\s+solidity\s+([^;]+);", re.IGNORECASE)
    for raw in lines:
        m = pragma_re.search(raw)
        if not m:
            continue
        spec = m.group(1)
        spec_no_ws = spec.replace(" ", "")
        if "<0.8" in spec_no_ws:
            return True
        mver = re.search(r"[\^~]?\s*0\.(\d+)", spec)
        if mver:
            try:
                minor = int(mver.group(1))
                if minor < 8 and "0.8" not in spec:
                    return True
            except ValueError:
                pass
        if spec_no_ws.startswith(">=") and spec_no_ws.startswith(">=0.") and "0.8" not in spec:
            try:
                minor = int(re.search(r">=0\.(\d+)", spec_no_ws).group(1))  # type: ignore[union-attr]
                if minor < 8:
                    return True
            except Exception:
                continue
    return False


def _detect_pre_08_unchecked_arithmetic(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    if not _is_pre_0_8_solidity(lines):
        return
    severity = "MEDIUM"
    in_block_comment = False
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        if "/*" in line:
            in_block_comment = True
        if in_block_comment and "*/" in line:
            in_block_comment = False
            continue
        if in_block_comment:
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("pragma "):
            continue
        if "++" in line or "--" in line:
            continue
        if ARITH_EXPR_PATTERN.search(line):
            yield Finding(
                file_path=file_path,
                line_number=idx,
                code="A007",
                severity=severity,
                message="Unchecked arithmetic in pre-0.8 Solidity (overflow/underflow risk).",
                line_text=line.rstrip(),
            )

def _line_offsets(source: str) -> list[int]:
    offsets = [0]
    offsets.extend(match.end() for match in re.finditer("\n", source))
    return offsets


def _detect_unchecked_low_level_call(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # The success flag has to go somewhere: into a condition, a return value or
    # another call. A dropped flag means a failed call looks like a good one.
    code_lines = _code_only_lines(lines)
    source = "\n".join(code_lines)
    offsets = _line_offsets(source)
    scopes = [
        (offsets[start - 1], offsets[end - 1] + len(code_lines[end - 1]))
        for start, end in _callable_spans(code_lines)
    ]
    for call in iter_low_level_calls(source):
        if call.kind == "transfer" or call.is_token_method:
            continue
        line_no = bisect_right(offsets, call.name_start)
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        scope = next(
            ((begin, end) for begin, end in scopes if begin <= call.name_start < end),
            (0, len(source)),
        )
        if result_is_checked(source, call, scope):
            continue
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A002",
            severity="MEDIUM",
            message=f"Result of .{call.kind}() is never checked, so a failed call goes unnoticed.",
            line_text=lines[line_no - 1].rstrip(),
        )


def _detect_delegatecall_usage(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Flag any usage of delegatecall regardless of success checks.
    # delegatecall executes code in the caller's context and is often dangerous
    # unless used in a well-reviewed proxy pattern.
    severity = "HIGH"
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        if DELEGATECALL_PATTERN.search(line):
            yield Finding(
                file_path=file_path,
                line_number=idx,
                code="A003",
                severity=severity,
                message="Use of delegatecall detected; review proxy pattern and calldata handling.",
                line_text=line.rstrip(),
            )


def _detect_selfdestruct_or_suicide(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    severity = "HIGH"
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        if SELFDESTRUCT_OR_SUICIDE_PATTERN.search(line):
            keyword = "selfdestruct" if "selfdestruct" in line.lower() else "suicide"
            yield Finding(
                file_path=file_path,
                line_number=idx,
                code="A004",
                severity=severity,
                message=f"Use of {keyword} detected; can brick contracts and break integrations.",
                line_text=line.rstrip(),
            )


def _detect_state_var_shadowing(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Heuristic: collect state variable names declared at contract scope, then
    # flag any function parameter that reuses the same identifier. Only lines at
    # the top level of a contract body count as declarations; statements inside
    # functions or modifiers (e.g. `balances[to] += amount;`) are not state.
    severity = "LOW"
    state_vars: set[str] = set()
    in_contract = False
    brace_depth = 0

    # First pass: gather state variables
    for raw in lines:
        code = _without_line_comment(raw)
        line = code.strip()
        depth_before = brace_depth
        brace_depth += code.count("{")
        brace_depth -= code.count("}")
        if CONTRACT_DECL_PATTERN.match(line):
            in_contract = True
            continue
        if in_contract and depth_before == 1 and ";" in code:
            lower = line.lower()
            if any(
                k in lower
                for k in (
                    "function ",
                    "event ",
                    "struct ",
                    "enum ",
                    "modifier ",
                    "using ",
                    "error ",
                )
            ):
                continue
            # The declared name is the last identifier before `=` or `;`.
            declaration = re.split(r"=|;", code, maxsplit=1)[0]
            identifiers = re.findall(r"[A-Za-z_]\w*", declaration)
            if identifiers:
                candidate = identifiers[-1]
                # Basic guard: avoid common qualifiers accidentally captured
                if candidate not in {
                    "public",
                    "private",
                    "internal",
                    "external",
                    "constant",
                    "immutable",
                    "memory",
                    "calldata",
                    "storage",
                    "payable",
                    "view",
                    "pure",
                    "virtual",
                    "override",
                }:
                    state_vars.add(candidate)
        if in_contract and brace_depth <= 0:
            in_contract = False

    # Second pass: check function parameter lists
    # Match the first parenthesised list (inputs), not a later `returns (...)`.
    func_sig = re.compile(r"\bfunction\b[^({;]*\((?P<params>[^)]*)\)")
    for idx, raw in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        m = func_sig.search(raw)
        if not m:
            continue
        params = m.group("params")
        for part in params.split(","):
            part = part.strip()
            if not part:
                continue
            identifiers = re.findall(r"[A-Za-z_]\w*", part)
            if not identifiers:
                continue
            candidate = identifiers[-1]
            if candidate in state_vars:
                yield Finding(
                    file_path=file_path,
                    line_number=idx,
                    code="A005",
                    severity=severity,
                    message=f'Function parameter "{candidate}" shadows a state variable.',
                    line_text=raw.rstrip(),
                )

def _detect_block_timestamp_usage(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    severity = "MEDIUM"
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        # Skip one-line block comments
        if "/*" in line and "*/" in line:
            continue
        if TIMESTAMP_PATTERN.search(line):
            yield Finding(
                file_path=file_path,
                line_number=idx,
                code="A006",
                severity=severity,
                message="Use of block.timestamp/now detected; time can be manipulated slightly.",
                line_text=line.rstrip(),
            )


def _detect_missing_access_control(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Heuristic: public/external functions that look privileged (by name or body)
    # and have no obvious modifier or msg.sender check.
    severity = "HIGH"
    for func in _iter_functions(lines):
        if ignore_next_lines and func.start_line in ignore_next_lines:
            continue
        if func.is_view_or_pure:
            continue
        if func.visibility in {"internal", "private"}:
            continue
        body = "\n".join(
            _without_line_comment(lines[idx])
            for idx in range(func.start_line - 1, func.end_line)
        )
        name_hit = func.name.lower() in SENSITIVE_FUNC_NAMES
        body_hit = bool(SENSITIVE_BODY_PATTERN.search(body))
        if not name_hit and not body_hit:
            continue
        if ACCESS_MODIFIER_PATTERN.search(func.header):
            continue
        if SENDER_GUARD_PATTERN.search(body):
            continue
        yield Finding(
            file_path=file_path,
            line_number=func.start_line,
            code="A009",
            severity=severity,
            message="Sensitive function appears to lack access control (heuristic).",
            line_text=lines[func.start_line - 1].rstrip(),
        )


def _detect_reentrancy_prone_calls(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Checks-effects-interactions, see reentrancy.py for what counts as stale state.
    code_lines = _code_only_lines(lines)
    source = "\n".join(code_lines)
    offsets = _line_offsets(source)
    functions = [
        Function(
            name=func.name,
            start=offsets[func.start_line - 1],
            end=offsets[func.end_line - 1] + len(code_lines[func.end_line - 1]),
            modifiers=func.modifiers,
        )
        for func in _iter_functions(code_lines)
    ]
    contracts = [
        (offsets[info.start_line - 1], offsets[info.end_line - 1], info)
        for info in _iter_contracts(code_lines)
    ]
    root_of = _family_roots([info for _, _, info in contracts])

    def family_of(function: Function) -> str:
        for begin, end, info in contracts:
            if begin <= function.start <= end:
                return root_of[info.name]
        return ""

    for offset, variable in stale_state_calls(source, functions, family_of):
        line_no = bisect_right(offsets, offset)
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A008",
            severity="HIGH",
            message=(
                f'External call before "{variable}" is updated; '
                "the callee can call back in while it still holds the old value (reentrancy)."
            ),
            line_text=lines[line_no - 1].rstrip(),
        )


def _family_roots(contracts: Sequence[_ContractInfo]) -> dict[str, str]:
    """Give contracts that inherit from each other in this file one shared label."""
    label = {info.name: info.name for info in contracts}
    for info in contracts:
        for base in info.bases:
            if base in label:
                old, new = label[info.name], label[base]
                label = {name: new if at == old else at for name, at in label.items()}
    return label


def _detect_tx_gasprice_usage(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        if GASPRICE_PATTERN.search(_without_line_comment(line)):
            yield Finding(
                file_path=file_path,
                line_number=idx,
                code="A010",
                severity="LOW",
                message="Logic relies on tx.gasprice, which the sender fully controls.",
                line_text=line.rstrip(),
            )


def _detect_blockhash_misuse(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # blockhash is only defined for the 256 most recent blocks, is miner-
    # influenceable, and blockhash(block.number) is always zero.
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if "/*" in line and "*/" in line:
            continue
        code = _without_line_comment(line)
        if not BLOCKHASH_CALL_PATTERN.search(code):
            continue
        if BLOCKHASH_CURRENT_PATTERN.search(code):
            message = "blockhash(block.number) is always zero and cannot seed randomness."
        else:
            message = (
                "blockhash is miner-influenceable and only defined for the last 256 blocks."
            )
        yield Finding(
            file_path=file_path,
            line_number=idx,
            code="A013",
            severity="MEDIUM",
            message=message,
            line_text=line.rstrip(),
        )


PREVRANDAO_PATTERN = re.compile(r"\bblock\s*\.\s*(?P<field>prevrandao|difficulty)\b")
YUL_PREVRANDAO_PATTERN = re.compile(r"(?<![\w.])(?P<field>prevrandao|difficulty)\s*\(\s*\)")
ASSEMBLY_START_PATTERN = re.compile(r"\bassembly\b[^{;]*\{")


def _lines_without_comments(lines: list[str]) -> list[str]:
    """Blank line and block comments, keeping string literals and line count."""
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
                continue
            if char in {'"', "'"}:
                quote = char
            chars.append(char)
            i += 1
        out.append("".join(chars))
    return out


def _code_only_lines(lines: list[str]) -> list[str]:
    """Blank out comments (line and block) and string literals, keeping line count."""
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
                if char == "\\":
                    i += 2
                    continue
                if char == quote:
                    quote = ""
                    chars.append(char)
                i += 1
                continue
            if char == "/" and nxt == "/":
                break
            if char == "/" and nxt == "*":
                in_block = True
                i += 2
                continue
            if char in {'"', "'"}:
                quote = char
            chars.append(char)
            i += 1
        out.append("".join(chars))
    return out


def _assembly_lines(code_lines: list[str]) -> set[int]:
    """1-based line numbers that sit inside an ``assembly { ... }`` block."""
    text = "\n".join(code_lines)
    inside: set[int] = set()
    for match in ASSEMBLY_START_PATTERN.finditer(text):
        depth = 0
        end = len(text)
        for index in range(match.end() - 1, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    end = index
                    break
        first = text.count("\n", 0, match.start()) + 1
        last = text.count("\n", 0, end) + 1
        inside.update(range(first, last + 1))
    return inside


def _detect_prevrandao_randomness(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Since the Merge, block.difficulty is an alias of block.prevrandao. The
    # proposer sees it before publishing and can skip a slot to re-roll it, so
    # it is not a safe source of randomness when value depends on the outcome.
    code_lines = _code_only_lines(lines)
    assembly = _assembly_lines(code_lines)
    for idx, code in enumerate(code_lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        match = PREVRANDAO_PATTERN.search(code)
        if match is None and idx in assembly:
            match = YUL_PREVRANDAO_PATTERN.search(code)
        if match is None:
            continue
        field = match.group("field")
        if field == "difficulty":
            message = (
                "block.difficulty is an alias of prevrandao since the Merge and can be "
                "biased by the block proposer; use a VRF or commit-reveal for randomness."
            )
        else:
            message = (
                "block.prevrandao is known to the block proposer and can be biased; "
                "use a VRF or commit-reveal for randomness."
            )
        yield Finding(
            file_path=file_path,
            line_number=idx,
            code="A031",
            severity="MEDIUM",
            message=message,
            line_text=lines[idx - 1].rstrip(),
        )


LATEST_ROUND_PATTERN = re.compile(r"\.\s*latestRoundData\s*\(")
GUARD_CALL_PATTERN = re.compile(r"\b(?:require|if)\s*\(", re.IGNORECASE)
IDENT_TAIL_PATTERN = re.compile(r"([A-Za-z_]\w*)\s*$")
SINGLE_LHS_PATTERN = re.compile(
    r"(?:[\w\s\[\]\(\)]+\s+)?(?P<name>[A-Za-z_]\w*)$"
)
STALE_TOKEN_PATTERN = re.compile(
    r"\b(?:heartbeat|timeout|stale|maxage|maxdelay|updatedat)\w*\b"
    r"|block\s*\.\s*timestamp|\bnow\b",
    re.IGNORECASE,
)


def _assignment_lhs(source: str, expr_start: int) -> str | None:
    """Text to the left of ``=`` for the statement that starts ``expr_start``."""
    bound = max(
        source.rfind(";", 0, expr_start),
        source.rfind("{", 0, expr_start),
        source.rfind("}", 0, expr_start),
    )
    chunk = source[bound + 1 : expr_start].rstrip()
    if not chunk.endswith("="):
        return None
    if len(chunk) >= 2 and chunk[-2] in "=!<>":
        return None
    return chunk[:-1].strip() or None


def _slot_ident(slot: str) -> str:
    match = IDENT_TAIL_PATTERN.search(slot.strip())
    return match.group(1) if match else ""


def _tuple_slot_names(lhs: str) -> list[str] | None:
    """Names unpacked from ``(roundId, answer, ...)``, including empty slots."""
    lhs = lhs.strip()
    if not lhs.startswith("("):
        return None
    inner = _extract_paren_args(lhs, 0)
    if inner is None:
        return None
    return [_slot_ident(part) for part in _split_top_level(inner, ",")]


def _guard_bodies(source: str) -> list[str]:
    bodies: list[str] = []
    for match in GUARD_CALL_PATTERN.finditer(source):
        inner = _extract_paren_args(source, match.end() - 1)
        if inner is not None:
            bodies.append(inner)
    return bodies


def _name_in(text: str, name: str) -> bool:
    return bool(re.search(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", text))


def _name_nonzero(text: str, name: str) -> bool:
    escaped = re.escape(name)
    return bool(
        re.search(
            rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])\s*(?:>|>=|!=)\s*0\b"
            rf"|\b0\s*(?:<|<=|!=)\s*(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])",
            text,
        )
    )


def _answer_is_checked(source: str, answer: str) -> bool:
    if not answer:
        return False
    return any(_name_nonzero(body, answer) for body in _guard_bodies(source))


def _staleness_is_checked(
    source: str, updated: str, round_id: str, answered: str
) -> bool:
    for body in _guard_bodies(source):
        if updated and _name_in(body, updated) and (
            STALE_TOKEN_PATTERN.search(body) or _name_nonzero(body, updated)
        ):
            return True
        if round_id and answered and _name_in(body, round_id) and _name_in(body, answered):
            return True
    return False


def _detect_unchecked_latest_round(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # latestRoundData can return a zero answer or a frozen updatedAt. Pricing
    # off that round without checking answer > 0 or freshness lets a stuck
    # feed mint, liquidate, or settle at the wrong price.
    message = (
        "Chainlink latestRoundData() is used without a staleness or answer > 0 "
        "check; a frozen or zero round can price assets wrong."
    )
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        for match in LATEST_ROUND_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            receiver_start = _receiver_start(source, match.start())
            lhs = _assignment_lhs(source, receiver_start)
            answer = ""
            updated = ""
            round_id = ""
            answered = ""
            if lhs:
                slots = _tuple_slot_names(lhs)
                if slots is not None:
                    if len(slots) > 0:
                        round_id = slots[0]
                    if len(slots) > 1:
                        answer = slots[1]
                    if len(slots) > 3:
                        updated = slots[3]
                    if len(slots) > 4:
                        answered = slots[4]
                else:
                    ident = SINGLE_LHS_PATTERN.search(lhs)
                    if ident:
                        base = ident.group("name")
                        answer = f"{base}.answer"
                        updated = f"{base}.updatedAt"
            if _answer_is_checked(source, answer) or _staleness_is_checked(
                source, updated, round_id, answered
            ):
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A032",
                severity="HIGH",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )


LATEST_ANSWER_PATTERN = re.compile(r"\.\s*latestAnswer\s*\(")
CMP_ZERO_AFTER_PATTERN = re.compile(r"(?:>|>=|!=|<=|<)\s*0\b")
CMP_ZERO_BEFORE_PATTERN = re.compile(r"\b0\s*(?:<|<=|!=|>|>=)\s*$")


def _expr_compared_to_zero(source: str, start: int, end: int) -> bool:
    """True if the call at ``[start:end]`` is compared with ``0`` (possibly through casts)."""
    i = end
    n = len(source)
    while i < n and source[i] in " \t\n)":
        i += 1
    if CMP_ZERO_AFTER_PATTERN.match(source[i:]):
        return True
    j = start
    while j > 0 and source[j - 1] in " \t\n(":
        j -= 1
    return bool(CMP_ZERO_BEFORE_PATTERN.search(source[:j]))


def _detect_unchecked_latest_answer(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # latestAnswer is the V2 feed API: one int256, no round id and no updatedAt.
    # A zero or negative figure still prices mints, liquidations, and settlements.
    message = (
        "Chainlink latestAnswer() is used without an answer > 0 check; "
        "a zero or negative round can price assets wrong."
    )
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        for match in LATEST_ANSWER_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            if _expr_compared_to_zero(source, match.start(), close_end):
                continue
            receiver_start = _receiver_start(source, match.start())
            lhs = _assignment_lhs(source, receiver_start)
            answer = ""
            if lhs:
                ident = SINGLE_LHS_PATTERN.search(lhs)
                if ident:
                    answer = ident.group("name")
            if _answer_is_checked(source, answer):
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A033",
                severity="HIGH",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )


SWAP_EXACT_PATTERN = re.compile(
    r"\.\s*(?P<method>"
    r"swapExactTokensForTokens(?:SupportingFeeOnTransferTokens)?"
    r"|swapExactETHForTokens(?:SupportingFeeOnTransferTokens)?"
    r"|swapExactTokensForETH(?:SupportingFeeOnTransferTokens)?"
    r"|exactInputSingle"
    r"|exactInput"
    r")\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
AMOUNT_OUT_MIN_FIELD_PATTERN = re.compile(
    r"\bamountOutMin(?:imum)?\s*:\s*(?P<value>[^,}\n]+)",
    re.IGNORECASE,
)
ZERO_AMOUNT_PATTERN = re.compile(
    r"^(?:0(?:x0+)?|u?int(?:\d+)?\s*\(\s*0(?:x0+)?\s*\))$",
    re.IGNORECASE,
)


def _swap_min_out_index(method: str) -> int | None:
    """Positional index of ``amountOutMin`` on Uniswap V2 ``swapExact*`` helpers."""
    name = method.lower()
    if name.startswith("swapexactethfortokens"):
        return 0
    if name.startswith("swapexacttokensfor"):
        return 1
    return None


def _is_zero_amount(text: str) -> bool:
    return bool(ZERO_AMOUNT_PATTERN.fullmatch(_unwrap_parens(text.strip())))


def _detect_zero_slippage_swap(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # amountOutMin / amountOutMinimum of 0 lets a sandwich take the whole
    # output. A caller-chosen minimum (even a small one) is enough to stay quiet.
    message = (
        "Uniswap-style swap uses amountOutMin 0, so a sandwich can steal the whole "
        "output. Set a minimum the caller is willing to receive."
    )
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        for match in SWAP_EXACT_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            args_text = source[match.end() : close_end - 1]
            flagged = False
            field = AMOUNT_OUT_MIN_FIELD_PATTERN.search(args_text)
            if field and _is_zero_amount(field.group("value")):
                flagged = True
            else:
                index = _swap_min_out_index(match.group("method"))
                if index is not None:
                    args = _split_top_level_args(args_text)
                    if len(args) > index and _is_zero_amount(args[index]):
                        flagged = True
            if not flagged:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A034",
                severity="HIGH",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )


QUOTE_OUT_CALL_PATTERN = re.compile(
    r"\.\s*(?P<method>"
    r"getAmounts(?:Out|In)"
    r"|getAmount(?:Out|In)"
    r"|quoteExact(?:Input|Output)(?:Single)?"
    r"|quote"
    r")\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
SWAP_EXACT_OUTPUT_PATTERN = re.compile(
    r"\.\s*(?P<method>"
    r"swapTokensForExactTokens"
    r"|swapTokensForExactETH"
    r"|exactOutputSingle"
    r"|exactOutput"
    r")\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
AMOUNT_IN_MAX_FIELD_PATTERN = re.compile(
    r"\bamountInMax(?:imum)?\s*:\s*(?P<value>[^,}\n]+)",
    re.IGNORECASE,
)


def _swap_max_in_index(method: str) -> int | None:
    """Positional index of ``amountInMax`` on Uniswap V2 ``swapTokensForExact*`` helpers."""
    name = method.lower()
    if name.startswith("swaptokensforexact"):
        return 1
    return None


def _named_field_value(text: str, field: str) -> str | None:
    """Return the value of a ``field: expr`` assignment, respecting nested commas."""
    match = re.search(rf"\b{re.escape(field)}\s*:", text, re.IGNORECASE)
    if not match:
        return None
    index = match.end()
    n = len(text)
    while index < n and text[index] in " \t\n":
        index += 1
    start = index
    depth = 0
    while index < n:
        char = text[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif char in ",}" and depth == 0:
            break
        index += 1
    value = text[start:index].strip()
    return value or None


def _end_of_call_and_indexes(text: str, open_paren: int) -> int | None:
    """End offset after a ``(...)`` and any trailing ``[...]`` groups."""
    end = _close_paren_end(text, open_paren)
    if end is None:
        return None
    while True:
        i = end
        n = len(text)
        while i < n and text[i] in " \t\n":
            i += 1
        if i >= n or text[i] != "[":
            return end
        depth = 0
        closed = None
        for j in range(i, n):
            if text[j] == "[":
                depth += 1
            elif text[j] == "]":
                depth -= 1
                if depth == 0:
                    closed = j + 1
                    break
        if closed is None:
            return None
        end = closed


def _indexed_name_span(expr: str) -> tuple[str, int] | None:
    """If ``expr`` starts with ``name[...]``, return the name and the end offset."""
    match = re.match(r"^(?P<name>[A-Za-z_]\w*)\s*\[", expr)
    if not match:
        return None
    depth = 0
    for index, char in enumerate(expr[match.end() - 1 :], start=match.end() - 1):
        if char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return match.group("name"), index + 1
    return None


def _is_unadjusted_quote_expr(expr: str, quote_names: set[str] | None = None) -> bool:
    """True if ``expr`` is a quote call (or alias) with no slippage math applied."""
    expr = _unwrap_parens(expr.strip())
    if not expr or _is_zero_amount(expr):
        return False
    names = quote_names or set()
    for match in QUOTE_OUT_CALL_PATTERN.finditer(expr):
        end = _end_of_call_and_indexes(expr, match.end() - 1)
        if end is None:
            continue
        # The text before the call is the receiver (router, a cast, ...).
        # Arithmetic on either side means a slippage adjustment is already applied.
        before = expr[: match.start()].strip()
        after = _unwrap_parens(expr[end:].strip())
        if after == "" and not re.search(r"[*/+\-]", before):
            return True
    if SIMPLE_NAME_PATTERN.fullmatch(expr) and expr in names:
        return True
    indexed = _indexed_name_span(expr)
    if indexed is not None:
        name, end = indexed
        if name in names and _unwrap_parens(expr[end:].strip()) == "":
            return True
    return False


def _quote_out_names(source: str) -> set[str]:
    """Locals assigned from an unadjusted ``getAmounts*`` / quoter result."""
    names: set[str] = set()
    for match in NAME_ASSIGN_PATTERN.finditer(source):
        if _is_unadjusted_quote_expr(match.group("value"), names):
            names.add(match.group("name"))
    return names


def _quoted_bound_from_swap_args(method: str, args_text: str) -> tuple[str, str] | None:
    """Return ``(expr, kind)`` for a swap's amountOutMin or amountInMax, if present."""
    name = method.lower()
    if name.startswith("exactoutput"):
        value = _named_field_value(args_text, "amountInMaximum") or _named_field_value(
            args_text, "amountInMax"
        )
        return (value, "max") if value else None
    if name.startswith("exactinput") or name.startswith("swapexact"):
        value = (
            _named_field_value(args_text, "amountOutMinimum")
            or _named_field_value(args_text, "amountOutMin")
        )
        if value:
            return value, "min"
        index = _swap_min_out_index(method)
        if index is not None:
            args = _split_top_level_args(args_text)
            if len(args) > index:
                return args[index], "min"
        return None
    value = _named_field_value(args_text, "amountInMaximum") or _named_field_value(
        args_text, "amountInMax"
    )
    if value:
        return value, "max"
    index = _swap_max_in_index(method)
    if index is not None:
        args = _split_top_level_args(args_text)
        if len(args) > index:
            return args[index], "max"
    return None


def _quoted_bound_from_params_literal(text: str) -> tuple[str, str] | None:
    """Return the slippage bound on a V3 ``Exact*Params`` literal, if present."""
    value = (
        _named_field_value(text, "amountOutMinimum")
        or _named_field_value(text, "amountOutMin")
    )
    if value:
        return value, "min"
    value = _named_field_value(text, "amountInMaximum") or _named_field_value(
        text, "amountInMax"
    )
    if value:
        return value, "max"
    return None


def _detect_quoted_min_swap(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A same-transaction quote used as amountOutMin or amountInMax already
    # matches the current (manipulable) price, so it is not a slippage bound.
    messages = {
        "min": (
            "Uniswap-style swap uses a same-transaction getAmountsOut/quote as "
            "amountOutMin, so a sandwich can move the price and still clear the "
            "minimum. Apply slippage or take the minimum from the caller."
        ),
        "max": (
            "Uniswap-style swap uses a same-transaction getAmountsIn/quote as "
            "amountInMax, so a sandwich can move the price and still stay under "
            "the max. Apply slippage or take the maximum from the caller."
        ),
    }
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        quote_names = _quote_out_names(source)
        hits: dict[int, str] = {}
        call_ranges: list[tuple[int, int]] = []
        swap_calls = (
            *SWAP_EXACT_PATTERN.finditer(source),
            *SWAP_EXACT_OUTPUT_PATTERN.finditer(source),
        )
        for match in swap_calls:
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            bound = _quoted_bound_from_swap_args(
                match.group("method"), source[match.end() : close_end - 1]
            )
            if bound is None:
                continue
            expr, kind = bound
            if not _is_unadjusted_quote_expr(expr, quote_names):
                continue
            line_no = start_line + source[: match.start()].count("\n")
            hits[line_no] = kind
            call_ranges.append((match.start(), close_end))
        for match in SWAP_PARAMS_LITERAL_PATTERN.finditer(source):
            # An inline params literal is already reported on the router call.
            if any(start <= match.start() < end for start, end in call_ranges):
                continue
            close_end = _close_paren_end(source, match.start("open"))
            if close_end is None:
                continue
            bound = _quoted_bound_from_params_literal(source[match.end() : close_end])
            if bound is None:
                continue
            expr, kind = bound
            if not _is_unadjusted_quote_expr(expr, quote_names):
                continue
            line_no = start_line + source[: match.start()].count("\n")
            hits.setdefault(line_no, kind)
        for line_no in sorted(hits):
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A040",
                severity="HIGH",
                message=messages[hits[line_no]],
                line_text=lines[line_no - 1].rstrip(),
            )


PERMIT_CALL_PATTERN = re.compile(r"\.\s*permit\s*\(")
# Argument count -> (position of the deadline, style). EIP-2612 is the
# 7-arg (v, r, s) form; some tokens add a 5-arg overload with packed
# signature bytes. The DAI-style permit takes 8 args with ``expiry`` at 3.
_PERMIT_DEADLINE_SLOTS = {5: (3, "eip2612"), 7: (3, "eip2612"), 8: (3, "dai")}


def _detect_zero_deadline_permit(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A zero EIP-2612 deadline is already expired, so the call always reverts.
    # For DAI-style permit, expiry 0 means the signature never expires.
    messages = {
        "eip2612": (
            "EIP-2612 permit() is called with deadline 0, which is already expired, "
            "so the call always reverts. Pass the deadline the owner signed."
        ),
        "dai": (
            "DAI-style permit() is called with expiry 0, so the signed approval "
            "never expires and can be submitted at any time. Use a real expiry."
        ),
    }
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        for match in PERMIT_CALL_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            args = _split_top_level_args(source[match.end() : close_end - 1])
            slot = _PERMIT_DEADLINE_SLOTS.get(len(args))
            if slot is None:
                continue
            index, style = slot
            if not _is_zero_amount(args[index]):
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A035",
                severity="MEDIUM",
                message=messages[style],
                line_text=lines[line_no - 1].rstrip(),
            )


SWAP_DEADLINE_CALL_PATTERN = re.compile(
    r"\.\s*(?P<method>"
    r"swap(?:Exact)?(?:Tokens|ETH)For(?:Exact)?(?:Tokens|ETH)"
    r"(?:SupportingFeeOnTransferTokens)?"
    r"|exactInput(?:Single)?"
    r"|exactOutput(?:Single)?"
    r")\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
# V3 params are often built on their own line before the router call.
SWAP_PARAMS_LITERAL_PATTERN = re.compile(
    r"\bExact(?:Input|Output)(?:Single)?Params\s*(?P<open>\()\s*\{",
    re.IGNORECASE,
)
DEADLINE_FIELD_PATTERN = re.compile(
    r"\bdeadline\s*:\s*(?P<value>[^,}\n]+)",
    re.IGNORECASE,
)


def _v3_literal_has_zero_deadline(text: str) -> bool:
    field = DEADLINE_FIELD_PATTERN.search(text)
    return bool(field and _is_zero_amount(field.group("value")))


def _detect_zero_deadline_swap(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Uniswap V2 routers and the V3 SwapRouter require
    # deadline >= block.timestamp, so a literal 0 is already expired and the
    # swap always reverts. V2 takes the deadline as the last argument; V3
    # takes it as a field on the params struct.
    message = (
        "Uniswap-style swap passes deadline 0, which is already expired, so the "
        "router always reverts. Pass a real deadline the caller chose."
    )
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        hits: set[int] = set()
        for match in SWAP_DEADLINE_CALL_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args_text = source[match.end() : close_end - 1]
            method = match.group("method").lower()
            if method.startswith("exact"):
                flagged = _v3_literal_has_zero_deadline(args_text)
            else:
                args = _split_top_level_args(args_text)
                flagged = len(args) in (4, 5) and _is_zero_amount(args[-1])
            if flagged:
                hits.add(match.start())
        for match in SWAP_PARAMS_LITERAL_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.start("open"))
            if close_end is None:
                continue
            if _v3_literal_has_zero_deadline(source[match.end() : close_end]):
                hits.add(match.start())
        # An inline params literal hits both loops on the same line; report once.
        hit_lines = {start_line + source[:offset].count("\n") for offset in hits}
        for line_no in sorted(hit_lines):
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A038",
                severity="MEDIUM",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )


INBOUND_TRANSFER_FROM_PATTERN = re.compile(
    r"\.\s*(?:safe)?transferFrom\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
BALANCE_OF_THIS_PATTERN = re.compile(
    r"\.\s*balanceOf\s*\(\s*(?:address\s*\(\s*this\s*\)|this)\s*\)",
    re.IGNORECASE,
)
THIS_ADDRESS_COMPACT = frozenset({"address(this)", "this"})


def _compact_ident(text: str) -> str:
    return re.sub(r"\s+", "", text.strip()).lower()


def _is_this_account(text: str) -> bool:
    return _compact_ident(text) in THIS_ADDRESS_COMPACT


def _expr_is_relational(text: str, start: int, end: int) -> bool:
    """True if ``text[start:end]`` sits next to ``==``, ``!=``, ``>=``, ``<=``, ``>``, or ``<``."""
    i = end
    n = len(text)
    while i < n and text[i] in WS_CHARS:
        i += 1
    for op in CMP_OPS:
        if text.startswith(op, i):
            return True
    i = start
    while i > 0 and text[i - 1] in WS_CHARS:
        i -= 1
    for op in CMP_OPS:
        if i >= len(op) and text[i - len(op) : i] == op:
            return True
    return False


def _expr_is_subtracted(text: str, start: int, end: int) -> bool:
    """True if ``text[start:end]`` is a minuend or subtrahend of ``-`` (not ``-=`` / ``--``)."""
    i = end
    n = len(text)
    while i < n and text[i] in WS_CHARS:
        i += 1
    if i < n and text[i] == "-" and not text.startswith("-=", i) and not text.startswith("--", i):
        return True
    i = start
    while i > 0 and text[i - 1] in WS_CHARS:
        i -= 1
    if i > 0 and text[i - 1] == "-":
        if i >= 2 and text[i - 2] == "-":
            return False
        if i >= 2 and text[i - 2] == "=":
            return False
        return True
    return False


def _inbound_transfer_from_ends(source: str) -> list[int]:
    """End offsets of ``transferFrom`` / ``safeTransferFrom`` whose recipient is this contract."""
    ends: list[int] = []
    for match in INBOUND_TRANSFER_FROM_PATTERN.finditer(source):
        close_end = _close_paren_end(source, match.end() - 1)
        if close_end is None:
            continue
        args = _split_top_level_args(source[match.end() : close_end - 1])
        if len(args) < 3 or not _is_this_account(args[1]):
            continue
        ends.append(close_end)
    return ends


def _names_assigned_from_balance_of_this(source: str) -> set[str]:
    """Locals whose initializer is a ``balanceOf(address(this))`` call."""
    names: set[str] = set()
    for match in NAME_ASSIGN_PATTERN.finditer(source):
        if BALANCE_OF_THIS_PATTERN.search(match.group("value")):
            names.add(match.group("name"))
    return names


def _assigned_name_for_balance(source: str, start: int, end: int) -> str | None:
    """Variable assigned from the ``balanceOf`` call at ``[start:end]``, if any."""
    for match in NAME_ASSIGN_PATTERN.finditer(source):
        value_start = match.start("value")
        value_end = match.end("value")
        if value_start <= start and end <= value_end:
            return match.group("name")
    return None


def _two_variable_delta_names(source: str) -> set[str]:
    """Names subtracted from each other when both came from ``balanceOf(this)``."""
    names = _names_assigned_from_balance_of_this(source)
    if len(names) < 2:
        return set()
    used: set[str] = set()
    for left in names:
        for right in names:
            if left == right:
                continue
            pattern = re.compile(
                rf"(?<![A-Za-z0-9_]){re.escape(left)}(?![A-Za-z0-9_])\s*-\s*"
                rf"(?<![A-Za-z0-9_]){re.escape(right)}(?![A-Za-z0-9_])"
            )
            if pattern.search(source):
                used.add(left)
                used.add(right)
    return used


def _detect_balance_of_this_as_received(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # After pulling tokens in, the contract's whole balance is not "what we just
    # received": a donation beforehand inflates it. Measure the delta, or use
    # the transfer amount.
    message = (
        "balanceOf(address(this)) is used as the amount received after a "
        "transferFrom; a donation can inflate it. Use the pulled amount or "
        "the balance delta."
    )
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        inbound_ends = _inbound_transfer_from_ends(source)
        if not inbound_ends:
            continue
        first_inbound = min(inbound_ends)
        delta_names = _two_variable_delta_names(source)
        for match in BALANCE_OF_THIS_PATTERN.finditer(source):
            if match.start() < first_inbound:
                continue
            if _expr_is_subtracted(source, match.start(), match.end()):
                continue
            if _expr_is_relational(source, match.start(), match.end()):
                continue
            assigned = _assigned_name_for_balance(source, match.start(), match.end())
            if assigned is not None and assigned in delta_names:
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A039",
                severity="HIGH",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )


SPOT_ORACLE_CALL_PATTERN = re.compile(
    r"\.\s*(?P<method>getReserves|slot0)\s*\(",
    re.IGNORECASE,
)
# A swap or Uniswap V3 TWAP in the same function is using the pool, not
# treating the current tick/reserves as an oracle.
SPOT_ORACLE_SAFE_CALL_PATTERN = re.compile(
    r"\.\s*(?:"
    r"swap(?:Exact[A-Za-z]*)?"
    r"|exactInput(?:Single)?"
    r"|exactOutput(?:Single)?"
    r"|observe"
    r")\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
SPOT_ORACLE_HELPER_NAMES = frozenset(
    {
        "getreserves",
        "slot0",
        "getamountin",
        "getamountout",
        "getamountsin",
        "getamountsout",
    }
)
SPOT_ORACLE_MESSAGES = {
    "getreserves": (
        "AMM getReserves() is used as a spot price; a flash loan can move the "
        "pool in the same transaction. Use a TWAP or a dedicated oracle."
    ),
    "slot0": (
        "AMM slot0() is used as a spot price; a flash loan can move the pool "
        "in the same transaction. Use a TWAP (observe) or a dedicated oracle."
    ),
}


def _detect_amm_spot_oracle(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # getReserves / slot0 is the current pool state. Reading it to price a mint,
    # liquidation, or settlement lets a flash loan move the pool in the same
    # transaction. A helper named getReserves/slot0/getAmounts*, or a function
    # that also swaps / calls observe(), is left alone.
    for func in _iter_functions(lines, include_constructors=True):
        if func.name.lower() in SPOT_ORACLE_HELPER_NAMES:
            continue
        source = _function_source(lines, func)
        if SPOT_ORACLE_SAFE_CALL_PATTERN.search(source):
            continue
        for match in SPOT_ORACLE_CALL_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            line_no = func.start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            method = match.group("method").lower()
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A036",
                severity="HIGH",
                message=SPOT_ORACLE_MESSAGES[method],
                line_text=lines[line_no - 1].rstrip(),
            )


MSG_VALUE_PATTERN = re.compile(r"\bmsg\.value\b")


def _extract_brace_body(text: str, open_index: int) -> str | None:
    """Return the text inside the ``{...}`` group that starts at ``open_index``."""
    if open_index >= len(text) or text[open_index] != "{":
        return None
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[open_index + 1 : index]
    return None


def _loop_body(source: str, header_start: int) -> tuple[int, str] | None:
    """Body text of the ``for``/``while`` whose keyword starts at ``header_start``."""
    open_paren = source.find("(", header_start)
    if open_paren < 0:
        return None
    close_end = _close_paren_end(source, open_paren)
    if close_end is None:
        return None
    index = close_end
    n = len(source)
    while index < n and source[index] in " \t\n\r":
        index += 1
    if index >= n:
        return None
    if source[index] == "{":
        body = _extract_brace_body(source, index)
        if body is None:
            return None
        return index + 1, body
    semi = source.find(";", index)
    if semi < 0:
        return None
    return index, source[index:semi]


def _detect_msg_value_in_loop(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Reading msg.value inside a loop credits the same payment on every
    # iteration. Cache it before the loop, or split it with a per-item amount.
    message = (
        "msg.value is read inside a loop, so one payment is counted on every "
        "iteration. Cache msg.value before the loop or split it with a per-item amount."
    )
    for func in _iter_functions(lines, include_constructors=True):
        source = _function_source(lines, func)
        for start, _kind, _inner in _iter_loop_headers(source):
            body_span = _loop_body(source, start)
            if body_span is None:
                continue
            body_index, body = body_span
            match = MSG_VALUE_PATTERN.search(body)
            if not match:
                continue
            line_no = func.start_line + source[: body_index + match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A037",
                severity="HIGH",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )


def _detect_events_missing_critical_params(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Events that record value movement or privilege changes should carry the
    # amount and/or address so off-chain indexers can reconstruct what happened.
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        code = _without_line_comment(line)
        match = EVENT_DECL_PATTERN.search(code)
        if not match:
            continue
        name = match.group("name")
        params = match.group("params")
        missing: list[str] = []
        if VALUE_EVENT_NAME_PATTERN.search(name) and not UINT_PARAM_PATTERN.search(params):
            missing.append("amount")
        if ADDRESS_EVENT_NAME_PATTERN.search(name) and not ADDRESS_PARAM_PATTERN.search(params):
            missing.append("address")
        if not missing:
            continue
        detail = " and ".join(missing)
        yield Finding(
            file_path=file_path,
            line_number=idx,
            code="A012",
            severity="LOW",
            message=f'Event "{name}" is missing a critical {detail} parameter.',
            line_text=line.rstrip(),
        )


def _detect_assert_misuse(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # assert() is for invariants that should never fail. Checks on caller input,
    # sent value, or balances are business rules and belong in require().
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        match = ASSERT_CALL_PATTERN.search(_without_line_comment(line))
        if match and USER_INPUT_PATTERN.search(match.group("expr")):
            yield Finding(
                file_path=file_path,
                line_number=idx,
                code="A011",
                severity="LOW",
                message="assert() checks caller input or balances; use require() instead.",
                line_text=line.rstrip(),
            )


def _struct_body_lines(lines: list[str]) -> set[int]:
    # Struct members are field layouts, not variables, so they are never "assigned".
    inside: set[int] = set()
    depth = 0
    for idx, line in enumerate(lines, start=1):
        code = _without_line_comment(line)
        if depth == 0 and STRUCT_START_PATTERN.search(code):
            depth = code.count("{") - code.count("}")
            continue
        if depth > 0:
            inside.add(idx)
            depth += code.count("{") - code.count("}")
    return inside


def _is_assigned(name: str, lines: list[str], start: int, end: int, skip: int) -> bool:
    assign = re.compile(ASSIGN_TARGET_FMT.format(name=re.escape(name)))
    tuple_assign = re.compile(TUPLE_ASSIGN_FMT.format(name=re.escape(name)))
    for lineno in range(start, end + 1):
        if lineno == skip:
            continue
        code = _without_line_comment(lines[lineno - 1])
        if assign.search(code) or tuple_assign.search(code):
            return True
    return False


def _detect_uninitialized_address(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # An address declared without a value and never assigned stays address(0).
    # State variables are searched across the whole file (constructor, setters);
    # locals only inside their own function.
    struct_lines = _struct_body_lines(lines)
    functions = list(_iter_functions(lines))
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        if idx in struct_lines:
            continue
        match = ADDRESS_DECL_NO_INIT_PATTERN.match(_without_line_comment(line))
        if not match:
            continue
        name = match.group("name")
        owner_func = next((f for f in functions if f.start_line <= idx <= f.end_line), None)
        if owner_func is None:
            start, end, kind = 1, len(lines), "State"
        else:
            start, end, kind = owner_func.start_line, owner_func.end_line, "Local"
        if _is_assigned(name, lines, start, end, skip=idx):
            continue
        yield Finding(
            file_path=file_path,
            line_number=idx,
            code="A015",
            severity="MEDIUM",
            message=f'{kind} address "{name}" is never assigned and stays address(0).',
            line_text=line.rstrip(),
        )


def _callable_params(header: str) -> str:
    """Return the parameter list inside the first parenthesized group of `header`."""
    start = header.find("(")
    if start < 0:
        return ""
    depth = 0
    for index, char in enumerate(header[start:], start=start):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return header[start + 1 : index]
    return ""


def _address_param_names(params: str) -> tuple[str, ...]:
    """Address argument names from a Solidity parameter list."""
    return tuple(match.group("name") for match in ADDRESS_PARAM_NAME_PATTERN.finditer(params))


def _has_zero_address_check(body: str, name: str) -> bool:
    """True if `name` is compared to address(0) anywhere in `body`."""
    pattern = re.compile(ZERO_ADDRESS_CHECK_FMT.format(name=re.escape(name)), re.IGNORECASE)
    return bool(pattern.search(body))


def _function_source(lines: list[str], func: _FunctionInfo) -> str:
    """Join a function header and body with line comments stripped."""
    return "\n".join(
        _without_line_comment(lines[index])
        for index in range(func.start_line - 1, func.end_line)
    )


def _enum_body_lines(lines: list[str]) -> set[int]:
    """Line numbers that sit inside an enum body (member names, not magic values)."""
    inside: set[int] = set()
    depth = 0
    for idx, line in enumerate(lines, start=1):
        code = _without_line_comment(line)
        if depth == 0 and ENUM_START_PATTERN.search(code):
            depth = code.count("{") - code.count("}")
            continue
        if depth > 0:
            inside.add(idx)
            depth += code.count("{") - code.count("}")
    return inside


def _is_trivial_number(literal: str) -> bool:
    """True for 0/1 in decimal, scientific, or dotted form."""
    normalized = literal.replace("_", "")
    try:
        if "." in normalized or "e" in normalized.lower():
            return float(normalized) in (0.0, 1.0)
        return int(normalized) in TRIVIAL_NUMBER_VALUES
    except ValueError:
        return False


def _detect_magic_numbers(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Bare numeric literals in logic are harder to review than named constants.
    enum_lines = _enum_body_lines(lines)
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        if idx in enum_lines:
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        if "/*" in line and "*/" in line:
            continue
        code = _without_line_comment(line)
        if not code.strip():
            continue
        if PRAGMA_OR_IMPORT_PATTERN.match(code):
            continue
        if CONSTANT_OR_IMMUTABLE_PATTERN.search(code):
            continue
        literals = [
            match.group("lit")
            for match in MAGIC_LITERAL_PATTERN.finditer(code)
            if not _is_trivial_number(match.group("lit"))
        ]
        if not literals:
            continue
        unique = list(dict.fromkeys(literals))
        if len(unique) == 1:
            detail = f"Magic number {unique[0]} is not a named constant."
        else:
            joined = ", ".join(unique)
            detail = f"Magic numbers {joined} are not named constants."
        yield Finding(
            file_path=file_path,
            line_number=idx,
            code="A017",
            severity="LOW",
            message=detail,
            line_text=line.rstrip(),
        )


def _detect_missing_zero_address_check(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Address parameters copied into storage without an address(0) guard can
    # permanently lock ownership, token, or treasury slots.
    for func in _iter_functions(lines, include_constructors=True):
        if func.is_view_or_pure:
            continue
        params = _address_param_names(_callable_params(func.header))
        if not params:
            continue
        body = _function_source(lines, func)
        local_names = {match.group("name") for match in LOCAL_ADDRESS_DECL_PATTERN.finditer(body)}
        for name in params:
            if _has_zero_address_check(body, name):
                continue
            store = re.compile(STORE_PARAM_FMT.format(name=re.escape(name)))
            for lineno in range(func.start_line, func.end_line + 1):
                if ignore_next_lines and lineno in ignore_next_lines:
                    continue
                code = _without_line_comment(lines[lineno - 1])
                match = store.search(code)
                if not match:
                    continue
                lhs = match.group("lhs")
                if lhs == name or lhs in local_names:
                    continue
                yield Finding(
                    file_path=file_path,
                    line_number=lineno,
                    code="A016",
                    severity="MEDIUM",
                    message=(
                        f'Address parameter "{name}" is stored without a zero-address check.'
                    ),
                    line_text=lines[lineno - 1].rstrip(),
                )


def _contract_typed_names(text: str) -> set[str]:
    """Names declared with a capitalized (contract or interface) type in `text`."""
    names: set[str] = set()
    for match in CONTRACT_TYPED_NAME_PATTERN.finditer(text):
        if match.group("type") in NON_CONTRACT_TYPES:
            continue
        names.add(match.group("name"))
    return names


def _state_level_lines(lines: list[str]) -> list[str]:
    """Lines outside any function or constructor body (state declarations)."""
    inside: set[int] = set()
    for func in _iter_functions(lines, include_constructors=True):
        inside.update(range(func.start_line, func.end_line + 1))
    return [
        _without_line_comment(line)
        for idx, line in enumerate(lines, start=1)
        if idx not in inside
    ]


def _external_call_kind(code: str, typed_names: set[str]) -> str | None:
    """Describe the external call on `code`, or None if it has none."""
    low_level = CTOR_LOW_LEVEL_CALL_PATTERN.search(code)
    if low_level:
        return f"call via .{low_level.group('method')}()"
    if CTOR_THIS_CALL_PATTERN.search(code):
        return "call through this (no code is deployed yet)"
    for match in CTOR_CAST_CALL_PATTERN.finditer(code):
        if match.group("type") not in NON_CONTRACT_TYPES:
            return f"call on {match.group('type')}(...)"  # cast-then-call, e.g. IERC20(t).x()
    for name in sorted(typed_names):
        if re.search(MEMBER_CALL_FMT.format(name=re.escape(name)), code):
            return f'call on contract "{name}"'
    return None


def _detect_constructor_external_calls(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Calling out while the contract is half-built hands control to code that
    # can re-enter or observe uninitialized state, and the address may be wrong.
    state_names = _contract_typed_names("\n".join(_state_level_lines(lines)))
    for func in _iter_functions(lines, include_constructors=True):
        if func.name != "constructor":
            continue
        source = _function_source(lines, func)
        typed_names = state_names | _contract_typed_names(source)
        body_start = func.start_line
        for lineno in range(func.start_line, func.end_line + 1):
            if "{" in _without_line_comment(lines[lineno - 1]):
                body_start = lineno
                break
        for lineno in range(body_start, func.end_line + 1):
            if ignore_next_lines and lineno in ignore_next_lines:
                continue
            code = _without_line_comment(lines[lineno - 1])
            if lineno == body_start:
                code = code.split("{", 1)[1]
            kind = _external_call_kind(code, typed_names)
            if kind is None:
                continue
            yield Finding(
                file_path=file_path,
                line_number=lineno,
                code="A018",
                severity="MEDIUM",
                message=f"External {kind} inside a constructor; the contract is not fully set up.",
                line_text=lines[lineno - 1].rstrip(),
            )


def _parse_bases(header: str) -> tuple[str, ...]:
    """Base contract names from a `contract X is A, B(1)` header."""
    match = re.search(r"\bis\b(?P<bases>[^{]*)\{", header, re.DOTALL)
    if not match:
        return ()
    names: list[str] = []
    depth = 0
    current: list[str] = []
    for char in match.group("bases"):
        if char == "(":
            depth += 1
            continue
        if char == ")":
            depth -= 1
            continue
        if char == "," and depth == 0:
            ident = re.findall(r"[A-Za-z_]\w*", "".join(current))
            if ident:
                names.append(ident[0])
            current = []
            continue
        if depth == 0:
            current.append(char)
    ident = re.findall(r"[A-Za-z_]\w*", "".join(current))
    if ident:
        names.append(ident[0])
    return tuple(names)


def _iter_contracts(lines: list[str]) -> Iterator[_ContractInfo]:
    n = len(lines)
    i = 0
    while i < n:
        match = TYPE_START_PATTERN.search(_without_line_comment(lines[i]))
        if not match:
            i += 1
            continue
        header_chunks: list[str] = []
        body_open_i: int | None = None
        is_proto = False
        j = i
        while j < n:
            piece = _without_line_comment(lines[j])
            header_chunks.append(piece)
            if "{" in piece:
                body_open_i = j
                break
            if ";" in piece:
                is_proto = True
                break
            j += 1
        if is_proto or body_open_i is None:
            i = j + 1
            continue
        brace = 0
        started = False
        end_i = body_open_i
        k = body_open_i
        while k < n:
            piece = _without_line_comment(lines[k])
            for ch in piece:
                if ch == "{":
                    brace += 1
                    started = True
                elif ch == "}":
                    brace -= 1
                    if started and brace == 0:
                        end_i = k
                        break
            if started and brace == 0:
                break
            k += 1
        header = "\n".join(header_chunks)
        yield _ContractInfo(
            name=match.group("name"),
            kind=match.group("kind"),
            is_abstract=bool(match.group("abstract")),
            start_line=i + 1,
            end_line=end_i + 1,
            bases=_parse_bases(header),
        )
        i = end_i + 1


def _extract_paren_args(text: str, open_index: int) -> str | None:
    """Return the text inside the parenthesis group that starts at `open_index`."""
    if open_index >= len(text) or text[open_index] != "(":
        return None
    depth = 0
    for index in range(open_index, len(text)):
        char = text[index]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[open_index + 1 : index]
    return None


def _args_from_open_paren(lines: list[str], line_idx: int, open_col: int) -> str | None:
    """Argument text of a call whose ``(`` sits at ``lines[line_idx][open_col]``.

    Reads following lines when the parenthesis group is not closed on the first.
    """
    text = _without_line_comment(lines[line_idx])
    args = _extract_paren_args(text, open_col)
    i = line_idx
    while args is None and i + 1 < len(lines):
        i += 1
        text += "\n" + _without_line_comment(lines[i])
        args = _extract_paren_args(text, open_col)
    return args


def _has_top_level_comma(args: str) -> bool:
    depth = 0
    for char in args:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            return True
    return False


def _split_top_level_args(args: str) -> list[str]:
    """Split a call argument list on commas that are not inside nested groups."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for char in args:
        if char in "([{":
            depth += 1
            current.append(char)
        elif char in ")]}":
            depth -= 1
            current.append(char)
        elif char == "," and depth == 0:
            piece = "".join(current).strip()
            if piece:
                parts.append(piece)
            current = []
        else:
            current.append(char)
    piece = "".join(current).strip()
    if piece:
        parts.append(piece)
    return parts


def _sends_ether(code: str) -> bool:
    """True if `code` sends ether (not an ERC-20 transfer)."""
    if SELFDESTRUCT_OR_SUICIDE_PATTERN.search(code):
        return True
    if ETHER_SEND_PATTERN.search(code):
        return True
    if CALL_WITH_VALUE_PATTERN.search(code):
        return True
    for match in ETHER_TRANSFER_OPEN_PATTERN.finditer(code):
        args = _extract_paren_args(code, match.end() - 1)
        if args is None:
            continue
        if not _has_top_level_comma(args):
            return True
    return False


def _header_is_payable(header: str, name: str) -> bool:
    """True if this callable can receive ether."""
    if name == "receive":
        return True
    after_params = header.split(")", 1)[-1].split("{", 1)[0]
    return bool(re.search(r"\bpayable\b", after_params))


def _payable_entry_label(func: _FunctionInfo) -> str:
    if func.name == "constructor":
        return "Payable constructor"
    if func.name == "receive":
        return "Payable receive()"
    if func.name == "fallback":
        return "Payable fallback()"
    return f'Payable function "{func.name}"'


def _contract_family_names(
    contract: _ContractInfo, by_name: dict[str, _ContractInfo]
) -> set[str]:
    """This contract plus same-file ancestors, following `is` lists."""
    family = {contract.name}
    stack = list(contract.bases)
    while stack:
        base = stack.pop()
        if base in family:
            continue
        family.add(base)
        parent = by_name.get(base)
        if parent is not None:
            stack.extend(parent.bases)
    return family


def _detect_payable_without_withdraw(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Ether that can enter a contract with no way out is stuck forever.
    # Same-file parents count as a withdraw path so inherited wallets are quiet.
    contracts = [c for c in _iter_contracts(lines) if c.kind == "contract"]
    if not contracts:
        return
    by_name = {c.name: c for c in contracts}
    functions = list(_iter_functions(lines, include_constructors=True))
    for contract in contracts:
        family = _contract_family_names(contract, by_name)
        family_source_parts: list[str] = []
        for member in contracts:
            if member.name not in family:
                continue
            family_source_parts.append(
                "\n".join(
                    _without_line_comment(lines[idx])
                    for idx in range(member.start_line - 1, member.end_line)
                )
            )
        if _sends_ether("\n".join(family_source_parts)):
            continue
        for func in functions:
            if not (contract.start_line <= func.start_line <= contract.end_line):
                continue
            if ignore_next_lines and func.start_line in ignore_next_lines:
                continue
            if func.is_view_or_pure:
                continue
            if func.name != "constructor" and func.visibility in {"internal", "private"}:
                continue
            if not _header_is_payable(func.header, func.name):
                continue
            label = _payable_entry_label(func)
            yield Finding(
                file_path=file_path,
                line_number=func.start_line,
                code="A019",
                severity="MEDIUM",
                message=f"{label} can receive ether, but the contract has no withdraw path.",
                line_text=lines[func.start_line - 1].rstrip(),
            )


def _iter_modifiers(lines: list[str]) -> Iterator[_ModifierInfo]:
    n = len(lines)
    i = 0
    while i < n:
        match = MODIFIER_START_PATTERN.search(_without_line_comment(lines[i]))
        if not match:
            i += 1
            continue
        header_chunks: list[str] = []
        body_open_i: int | None = None
        is_proto = False
        j = i
        while j < n:
            piece = _without_line_comment(lines[j])
            header_chunks.append(piece)
            if "{" in piece:
                body_open_i = j
                break
            if ";" in piece:
                is_proto = True
                break
            j += 1
        if is_proto or body_open_i is None:
            i = j + 1
            continue
        brace = 0
        started = False
        end_i = body_open_i
        k = body_open_i
        while k < n:
            piece = _without_line_comment(lines[k])
            for ch in piece:
                if ch == "{":
                    brace += 1
                    started = True
                elif ch == "}":
                    brace -= 1
                    if started and brace == 0:
                        end_i = k
                        break
            if started and brace == 0:
                break
            k += 1
        yield _ModifierInfo(
            name=match.group("name"),
            start_line=i + 1,
            end_line=end_i + 1,
            header="\n".join(header_chunks),
        )
        i = end_i + 1


def _is_owner_modifier_name(name: str) -> bool:
    return name.lower() in OWNER_MODIFIER_NAMES


def _modifier_source(lines: list[str], modifier: _ModifierInfo) -> str:
    return "\n".join(
        _without_line_comment(lines[idx])
        for idx in range(modifier.start_line - 1, modifier.end_line)
    )


def _has_real_sender_compare(text: str) -> bool:
    for match in SENDER_COMPARE_PATTERN.finditer(text):
        window = text[max(0, match.start() - 48) : match.end() + 48]
        if SENDER_TAUTOLOGY_PATTERN.search(window):
            continue
        return True
    return False


def _has_auth_check(text: str) -> bool:
    if _has_real_sender_compare(text):
        return True
    return bool(OWNER_HELPER_PATTERN.search(text))


def _close_paren_end(text: str, open_index: int) -> int | None:
    """Return the index just after the matching ``)``, or None if unbalanced."""
    args = _extract_paren_args(text, open_index)
    if args is None:
        return None
    return open_index + len(args) + 2


def _expr_is_compared(text: str, start: int, end: int) -> bool:
    """True if ``text[start:end]`` is the left or right side of ``==`` / ``!=``."""
    i = end
    n = len(text)
    while i < n and text[i] in WS_CHARS:
        i += 1
    if text.startswith("==", i) or text.startswith("!=", i):
        return True
    i = start
    while i > 0 and text[i - 1] in WS_CHARS:
        i -= 1
    return i >= 2 and text[i - 2 : i] in ("==", "!=")


def _name_is_compared(text: str, name: str) -> bool:
    """True if ``name`` appears in an equality or inequality in ``text``."""
    pattern = re.compile(NAME_COMPARE_FMT.format(name=re.escape(name)))
    return bool(pattern.search(text))


# Relational ops only: ``==`` / ``!=`` are not a slippage bound, and
# ``>>`` / ``<<`` are shifts, not comparisons.
_BOUND_AFTER_FMT = (
    r"(?<![A-Za-z0-9_]){name}(?![A-Za-z0-9_])\s*(?:>=|<=|>(?!>)|<(?!<))"
)
_BOUND_BEFORE_FMT = (
    r"(?:>=|<=|>(?!>)|<(?!<))\s*(?<![A-Za-z0-9_]){name}(?![A-Za-z0-9_])"
)
_RETURN_NAME_FMT = r"\breturn\s+{name}\s*;"


def _expr_is_bounded(text: str, start: int, end: int) -> bool:
    """True if ``text[start:end]`` is compared with ``>``, ``>=``, ``<``, or ``<=``."""
    i = end
    n = len(text)
    while i < n and text[i] in WS_CHARS:
        i += 1
    if text.startswith(">=", i) or text.startswith("<=", i):
        return True
    if i < n and text[i] == ">" and not text.startswith(">>", i):
        return True
    if i < n and text[i] == "<" and not text.startswith("<<", i):
        return True
    i = start
    while i > 0 and text[i - 1] in WS_CHARS:
        i -= 1
    if i >= 2 and text[i - 2 : i] in (">=", "<="):
        return True
    if i >= 1 and text[i - 1] in "><":
        # already consumed a doubled shift if the previous char matches
        if i >= 2 and text[i - 2] == text[i - 1]:
            return False
        return True
    return False


def _name_is_bounded(text: str, name: str) -> bool:
    """True if ``name`` is compared with a relational operator in ``text``."""
    escaped = re.escape(name)
    after = re.compile(_BOUND_AFTER_FMT.format(name=escaped))
    before = re.compile(_BOUND_BEFORE_FMT.format(name=escaped))
    return bool(after.search(text) or before.search(text))


def _name_is_returned(text: str, name: str) -> bool:
    """True if ``name`` is returned as a bare value in ``text``."""
    return bool(re.search(_RETURN_NAME_FMT.format(name=re.escape(name)), text))


def _assigned_name_before(text: str, call_start: int) -> str | None:
    """Variable assigned from the expression that starts at ``call_start``, if any."""
    match = ASSIGN_NAME_BEFORE_CALL_PATTERN.search(text[:call_start])
    if not match:
        return None
    name = match.group("name")
    if name.lower() in ASSIGN_SKIP_NAMES:
        return None
    return name


def _iter_ecrecover_calls(source: str) -> Iterator[tuple[int, int, str | None]]:
    """Yield ``(start, end, assigned_name)`` for each ``ecrecover(...)`` in ``source``."""
    for match in ECRECOVER_PATTERN.finditer(source):
        close_end = _close_paren_end(source, match.end() - 1)
        if close_end is None:
            continue
        yield match.start(), close_end, _assigned_name_before(source, match.start())


def _detect_ecrecover_without_signer_check(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # ecrecover returns address(0) on failure. Using that value as a signer
    # without rejecting zero or matching a known identity treats a bad
    # signature as a valid one.
    for func in _iter_functions(lines, include_constructors=True):
        source = _function_source(lines, func)
        for start, end, name in _iter_ecrecover_calls(source):
            line_no = func.start_line + source[:start].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            if _expr_is_compared(source, start, end):
                continue
            if name and _name_is_compared(source[end:], name):
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A021",
                severity="HIGH",
                message=(
                    "ecrecover result is used without a zero-address or "
                    "identity check on the signer."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


def _detect_stipend_ether_send(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # address.transfer/send forward only 2300 gas. That stipend is often too
    # small for the recipient, so the send reverts or returns false. Prefer a
    # low-level call with value and a success check. A two-argument
    # .transfer(to, amount) is treated as ERC-20, not ether.
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        code = _without_line_comment(line)
        if not code.strip():
            continue
        for match in ETHER_SEND_PATTERN.finditer(code):
            args = _args_from_open_paren(lines, idx - 1, match.end() - 1)
            if args is None or _has_top_level_comma(args):
                continue
            yield Finding(
                file_path=file_path,
                line_number=idx,
                code="A022",
                severity="MEDIUM",
                message=(
                    "address.send() forwards only 2300 gas; prefer call{value: ...} "
                    "and check success."
                ),
                line_text=line.rstrip(),
            )
        for match in ETHER_TRANSFER_OPEN_PATTERN.finditer(code):
            args = _args_from_open_paren(lines, idx - 1, match.end() - 1)
            if args is None or _has_top_level_comma(args):
                continue
            yield Finding(
                file_path=file_path,
                line_number=idx,
                code="A022",
                severity="MEDIUM",
                message=(
                    "address.transfer() forwards only 2300 gas; prefer call{value: ...} "
                    "and check success."
                ),
                line_text=line.rstrip(),
            )


def _detect_incorrect_only_owner(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # onlyOwner that never checks the caller, checks after `_;`, or uses
    # tx.origin is access control that looks real and does nothing useful.
    for modifier in _iter_modifiers(lines):
        if ignore_next_lines and modifier.start_line in ignore_next_lines:
            continue
        if not _is_owner_modifier_name(modifier.name):
            continue
        source = _modifier_source(lines, modifier)
        placeholder = MODIFIER_PLACEHOLDER_PATTERN.search(source)
        before = source[: placeholder.start()] if placeholder else source
        after = source[placeholder.end() :] if placeholder else ""
        if TX_ORIGIN_COMPARE_IN_MOD_PATTERN.search(before) and not _has_real_sender_compare(
            before
        ):
            message = (
                f'Modifier "{modifier.name}" authenticates with tx.origin; use msg.sender.'
            )
        elif SENDER_TAUTOLOGY_PATTERN.search(before) and not _has_auth_check(before):
            message = f'Modifier "{modifier.name}" compares msg.sender to itself.'
        elif REQUIRE_TRUE_PATTERN.search(before) and not _has_auth_check(before):
            message = f'Modifier "{modifier.name}" requires true and never checks the caller.'
        elif _has_auth_check(before):
            continue
        elif _has_auth_check(after):
            message = (
                f'Modifier "{modifier.name}" checks authorization after the function body runs.'
            )
        else:
            message = f'Modifier "{modifier.name}" never checks the caller.'
        yield Finding(
            file_path=file_path,
            line_number=modifier.start_line,
            code="A020",
            severity="HIGH",
            message=message,
            line_text=lines[modifier.start_line - 1].rstrip(),
        )


ENCODE_PACKED_PATTERN = re.compile(r"\babi\s*\.\s*encodePacked\s*\(", re.IGNORECASE)
NAMED_TYPE_PATTERN = re.compile(
    r"\b(?P<base>string|bytes(?:[1-9]|[12]\d|3[0-2])?|address|bool|u?int(?:\d+)?)"
    r"(?P<suffix>(?:\s+(?:memory|calldata|storage|payable|public|private|internal|"
    r"constant|immutable|indexed))*(?:\s*\[[^\]]*\])?(?:\s+(?:memory|calldata|storage))*)"
    r"\s+(?P<name>[A-Za-z_]\w*)",
    re.IGNORECASE,
)
BYTES_NN_CAST_PATTERN = re.compile(r"^bytes(?:[1-9]|[12]\d|3[0-2])\s*\(", re.IGNORECASE)
BYTES_CAST_PATTERN = re.compile(r"^bytes\s*\(", re.IGNORECASE)
STRING_CAST_PATTERN = re.compile(r"^string\s*\(", re.IGNORECASE)
HEX_LITERAL_PATTERN = re.compile(r"^hex[\"']", re.IGNORECASE)
BARE_IDENT_PATTERN = re.compile(r"^[A-Za-z_]\w*$")
MSG_DATA_PATTERN = re.compile(r"\bmsg\.data\b")
ARRAY_NAME_PATTERN = re.compile(
    r"\[[^\]]*\]\s+(?:memory|calldata|storage)?\s*(?P<name>[A-Za-z_]\w*)",
    re.IGNORECASE,
)
INITIALIZER_LOCK_MODIFIERS = frozenset(
    {"initializer", "reinitializer", "onlyinitializing"}
)
INITIALIZER_FUNC_NAMES = frozenset({"initialize", "reinitialize"})
UPGRADEABLE_BASE_HINTS = ("initializable", "upgradeable")
UPGRADE_FUNC_NAMES = frozenset(
    {"upgradeto", "upgradetoandcall", "_authorizeupgrade"}
)
DISABLE_INITIALIZERS_CALL_PATTERN = re.compile(r"\b_disableInitializers\s*\(")

SOLIDITY_PRAGMA_PATTERN = re.compile(r"^\s*pragma\s+solidity\s+(?P<spec>[^;]+);")
EXACT_VERSION_PATTERN = re.compile(r"^=?\s*\d+\.\d+\.\d+$")
VERSION_NUMBER_PATTERN = re.compile(r"\d+\.\d+\.\d+")
CONTRACT_OR_LIBRARY_PATTERN = re.compile(r"^\s*(?:abstract\s+)?(?:contract|library)\s+[A-Za-z_]")
NON_PRODUCTION_SUFFIXES = (".t.sol", ".s.sol")


def _is_non_production_file(file_path: Path) -> bool:
    """Foundry tests (``.t.sol``), scripts (``.s.sol``) and mocks never ship."""
    name = file_path.name
    if name.endswith(NON_PRODUCTION_SUFFIXES):
        return True
    stem = name[: -len(".sol")] if name.endswith(".sol") else name
    return stem.startswith("Mock") or stem.endswith("Mock")


def _floating_reason(spec: str) -> str | None:
    """Return why a ``pragma solidity`` version spec floats, or None if it is pinned."""
    compact = " ".join(spec.split())
    if EXACT_VERSION_PATTERN.match(compact):
        return None
    if "||" in compact:
        return "allows several version ranges"
    if " - " in compact:
        return "is a hyphen range"
    if "^" in compact:
        return "uses ^ and accepts newer compiler releases"
    if "~" in compact:
        return "uses ~ and accepts any later patch compiler"
    if ">" in compact:
        return "has an open lower bound"
    if "<" in compact:
        return "only sets an upper bound"
    if "*" in compact or re.search(r"\.[xX]\b", compact):
        return "uses a wildcard version"
    return "does not name one exact compiler version"


def _type_is_dynamic(base: str, suffix: str) -> bool:
    """True for string, unbounded bytes, or any array type."""
    if "[" in suffix:
        return True
    lowered = base.lower()
    return lowered in {"string", "bytes"}


def _dynamic_names_in(text: str) -> set[str]:
    """Identifiers declared as string, bytes, or an array in ``text``."""
    names: set[str] = set()
    for match in NAMED_TYPE_PATTERN.finditer(text):
        if _type_is_dynamic(match.group("base"), match.group("suffix")):
            names.add(match.group("name"))
    for match in ARRAY_NAME_PATTERN.finditer(text):
        names.add(match.group("name"))
    return names


def _arg_is_dynamic(arg: str, dynamic_names: set[str]) -> bool:
    """True if a packed argument is a dynamic Solidity value."""
    stripped = arg.strip()
    if not stripped:
        return False
    if STRING_CAST_PATTERN.match(stripped):
        return True
    if BYTES_CAST_PATTERN.match(stripped) and not BYTES_NN_CAST_PATTERN.match(stripped):
        return True
    if stripped[0] in {'"', "'"} or HEX_LITERAL_PATTERN.match(stripped):
        return True
    if MSG_DATA_PATTERN.search(stripped):
        return True
    if BARE_IDENT_PATTERN.fullmatch(stripped):
        return stripped in dynamic_names
    return False


def _comment_stripped_source(lines: list[str]) -> str:
    return "\n".join(_without_line_comment(line) for line in lines)


def _detect_encode_packed_collision(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # abi.encodePacked concatenates without a length prefix, so two dynamic
    # values can be split more than one way and still hash to the same digest.
    source = _comment_stripped_source(lines)
    state_names = _dynamic_names_in("\n".join(_state_level_lines(lines)))
    functions = list(_iter_functions(lines, include_constructors=True))
    for match in ENCODE_PACKED_PATTERN.finditer(source):
        args_text = _extract_paren_args(source, match.end() - 1)
        if args_text is None:
            continue
        line_no = source[: match.start()].count("\n") + 1
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        owner = next((f for f in functions if f.start_line <= line_no <= f.end_line), None)
        names = set(state_names)
        if owner is not None:
            names |= _dynamic_names_in(_function_source(lines, owner))
        args = _split_top_level_args(args_text)
        dynamic = [arg for arg in args if _arg_is_dynamic(arg, names)]
        if len(dynamic) < 2:
            continue
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A024",
            severity="HIGH",
            message=(
                "abi.encodePacked of multiple dynamic types can collide; use abi.encode."
            ),
            line_text=lines[line_no - 1].rstrip(),
        )


def _is_initializer_function(name: str) -> bool:
    lowered = name.lower()
    return lowered in INITIALIZER_FUNC_NAMES or lowered.startswith("initialize")


def _has_initializer_lock(func: _FunctionInfo) -> bool:
    return any(mod.lower() in INITIALIZER_LOCK_MODIFIERS for mod in func.modifiers)


def _looks_upgradeable(contract: _ContractInfo, functions: Sequence[_FunctionInfo]) -> bool:
    for base in contract.bases:
        lowered = base.lower()
        if any(hint in lowered for hint in UPGRADEABLE_BASE_HINTS) or lowered == "uups":
            return True
    owned = [
        func
        for func in functions
        if contract.start_line <= func.start_line <= contract.end_line
    ]
    for func in owned:
        if _has_initializer_lock(func):
            return True
        if func.name.lower() in UPGRADE_FUNC_NAMES:
            return True
    return False


def _constructor_disables_initializers(
    contract: _ContractInfo, functions: Sequence[_FunctionInfo], lines: list[str]
) -> bool:
    for func in functions:
        if func.name != "constructor":
            continue
        if not (contract.start_line <= func.start_line <= contract.end_line):
            continue
        if DISABLE_INITIALIZERS_CALL_PATTERN.search(_function_source(lines, func)):
            return True
    return False


def _family_disables_initializers(
    contract: _ContractInfo,
    by_name: dict[str, _ContractInfo],
    functions: Sequence[_FunctionInfo],
    lines: list[str],
) -> bool:
    for name in _contract_family_names(contract, by_name):
        member = by_name.get(name)
        if member is None:
            continue
        if _constructor_disables_initializers(member, functions, lines):
            return True
    return False


def _detect_upgradeable_initializer(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Proxy implementations that leave initialize() public without the
    # initializer lock can be taken over, and implementations that skip
    # _disableInitializers() in the constructor can be initialized directly.
    contracts = [c for c in _iter_contracts(lines) if c.kind == "contract"]
    if not contracts:
        return
    by_name = {c.name: c for c in contracts}
    functions = list(_iter_functions(lines, include_constructors=True))
    for contract in contracts:
        owned = [
            func
            for func in functions
            if contract.start_line <= func.start_line <= contract.end_line
        ]
        for func in owned:
            if ignore_next_lines and func.start_line in ignore_next_lines:
                continue
            if not _is_initializer_function(func.name):
                continue
            if func.is_view_or_pure:
                continue
            if func.visibility in {"internal", "private"}:
                continue
            if _has_initializer_lock(func):
                continue
            yield Finding(
                file_path=file_path,
                line_number=func.start_line,
                code="A025",
                severity="HIGH",
                message=(
                    f'Upgradeable initializer "{func.name}" is {func.visibility or "public"} '
                    "without an initializer lock."
                ),
                line_text=lines[func.start_line - 1].rstrip(),
            )
        if contract.is_abstract:
            continue
        if not _looks_upgradeable(contract, functions):
            continue
        if _family_disables_initializers(contract, by_name, functions, lines):
            continue
        ctor = next((f for f in owned if f.name == "constructor"), None)
        if ctor is not None and ignore_next_lines and ctor.start_line in ignore_next_lines:
            continue
        if ctor is None and ignore_next_lines and contract.start_line in ignore_next_lines:
            continue
        if ctor is None:
            line_no = contract.start_line
            message = (
                f'Upgradeable contract "{contract.name}" has no constructor calling '
                "_disableInitializers()."
            )
        else:
            line_no = ctor.start_line
            message = (
                f'Upgradeable contract "{contract.name}" constructor does not call '
                "_disableInitializers()."
            )
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A025",
            severity="HIGH",
            message=message,
            line_text=lines[line_no - 1].rstrip(),
        )


SIGNATURE_CHECK_PATTERN = re.compile(
    r"\becrecover\s*\(|\.\s*(?:try)?[Rr]ecover\s*\(|\bisValidSignatureNow\s*\("
)
SIGNED_DIGEST_PATTERN = re.compile(
    r"\bkeccak256\s*\(|\b_hashTypedDataV4\s*\(|\btoEthSignedMessageHash\s*\(|"
    r"\btoTypedDataHash\s*\("
)
NONCE_EVIDENCE_PATTERN = re.compile(
    r"nonce|\b(?:used|executed|consumed|claimed|spent|redeemed)\w*\s*\[",
    re.IGNORECASE,
)
DEADLINE_EVIDENCE_PATTERN = re.compile(
    r"deadline|expir|valid_?(?:until|before|after)|\bblock\.(?:timestamp|number)\b",
    re.IGNORECASE,
)
CHAIN_EVIDENCE_PATTERN = re.compile(
    r"chain_?id|domain_?separator|\b_hashTypedDataV4\b|\btoTypedDataHash\b",
    re.IGNORECASE,
)
SIGNATURE_VERIFIER_NAMES = frozenset({"isValidSignature"})


def _calls_function(source: str, name: str) -> bool:
    return bool(re.search(rf"(?<![\w.]){re.escape(name)}\s*\(", source))


def _missing_replay_guards(evidence: str) -> list[str]:
    """Replay guards that leave no trace in ``evidence``."""
    missing: list[str] = []
    if not NONCE_EVIDENCE_PATTERN.search(evidence):
        missing.append("nonce")
    if not DEADLINE_EVIDENCE_PATTERN.search(evidence):
        missing.append("deadline")
    if not CHAIN_EVIDENCE_PATTERN.search(evidence):
        missing.append("chain id")
    return missing


def _detect_signature_replay(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A signature over data with no nonce can be submitted again, one with no
    # deadline stays valid forever, and one with no chain id can be replayed
    # on a fork or another chain. Only digests the contract builds itself are
    # judged; a digest passed in already hashed is opaque to a line scanner.
    contracts = [c for c in _iter_contracts(lines) if c.kind == "contract"]
    if not contracts:
        return
    functions = list(_iter_functions(lines, include_constructors=True))
    sources = {id(func): _function_source(lines, func) for func in functions}
    for contract in contracts:
        owned = [
            func
            for func in functions
            if contract.start_line <= func.start_line <= contract.end_line
        ]
        for func in owned:
            if func.name in SIGNATURE_VERIFIER_NAMES:
                continue
            source = sources[id(func)]
            match = SIGNATURE_CHECK_PATTERN.search(source)
            if not match:
                continue
            line_no = func.start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            # Callers in the same contract often hash the message and bump
            # the nonce before handing the digest to a shared helper.
            callers = [
                sources[id(other)]
                for other in owned
                if other is not func and _calls_function(sources[id(other)], func.name)
            ]
            evidence = "\n".join([source, *callers])
            if not SIGNED_DIGEST_PATTERN.search(evidence):
                continue
            missing = _missing_replay_guards(evidence)
            if not missing:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A026",
                severity="HIGH",
                message=(
                    f'Signature checked in "{func.name}" can be replayed; the signed data has '
                    f"no {', '.join(missing)}."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


EXTCODESIZE_PATTERN = re.compile(r"\bextcodesize\s*\(", re.IGNORECASE)
CODE_LENGTH_PATTERN = re.compile(r"\.code\.length\b", re.IGNORECASE)
THIS_CODE_LENGTH_PATTERN = re.compile(
    r"(?:address\s*\(\s*this\s*\)|\bthis)\s*\.\s*code\s*\.\s*length\b",
    re.IGNORECASE,
)
IDENT_ASSIGN_BEFORE_PATTERN = re.compile(r"\b(?P<name>[A-Za-z_]\w*)\s*:?=\s*")
ZEROISH_LITERAL_PATTERN = re.compile(r"^(?:0(?:x0+)?|1)$", re.IGNORECASE)
YUL_SIZE_CMP = frozenset({"eq", "lt", "gt", "slt", "sgt", "iszero"})
THIS_ACCOUNT_ARGS = frozenset({"address(this)", "this", "address()"})
CMP_OPS = ("==", "!=", ">=", "<=", ">", "<")
ASSIGN_SKIP_FOR_SIZE = ASSIGN_SKIP_NAMES | {"let"}


def _skip_ws_left(text: str, index: int) -> int:
    while index > 0 and text[index - 1] in WS_CHARS:
        index -= 1
    return index


def _matching_open(text: str, close_index: int) -> int | None:
    closer = text[close_index]
    opener = {")": "(", "]": "["}.get(closer)
    if opener is None:
        return None
    depth = 0
    for index in range(close_index, -1, -1):
        char = text[index]
        if char == closer:
            depth += 1
        elif char == opener:
            depth -= 1
            if depth == 0:
                return index
    return None


def _ident_start(text: str, index: int) -> int:
    while index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
        index -= 1
    return index


def _receiver_start(text: str, dot_index: int) -> int:
    """Start of the receiver of a `.code.length` access at ``dot_index``."""
    index = _skip_ws_left(text, dot_index)
    while index > 0:
        index = _skip_ws_left(text, index)
        if index > 0 and text[index - 1] in ")]":
            open_index = _matching_open(text, index - 1)
            if open_index is None:
                break
            index = _skip_ws_left(text, open_index)
            index = _ident_start(text, index)
            index = _skip_ws_left(text, index)
            if index > 0 and text[index - 1] == ".":
                index -= 1
                continue
            break
        if index > 0 and (text[index - 1].isalnum() or text[index - 1] == "_"):
            index = _ident_start(text, index)
            index = _skip_ws_left(text, index)
            if index > 0 and text[index - 1] == ".":
                index -= 1
                continue
            break
        break
    return index


def _ident_before_open_paren(text: str, open_index: int) -> str | None:
    index = _skip_ws_left(text, open_index)
    end = index
    index = _ident_start(text, index)
    name = text[index:end]
    return name or None


def _literal_is_zeroish(text: str) -> bool:
    return bool(ZEROISH_LITERAL_PATTERN.match(text.strip()))


def _read_literal(text: str, index: int, *, reverse: bool) -> str:
    if reverse:
        end = index
        while end >= 0 and text[end] in WS_CHARS:
            end -= 1
        start = end
        while start >= 0 and (text[start].isalnum() or text[start] == "_"):
            start -= 1
        return text[start + 1 : end + 1]
    start = index
    n = len(text)
    while start < n and text[start] in WS_CHARS:
        start += 1
    end = start
    while end < n and (text[end].isalnum() or text[end] == "_"):
        end += 1
    return text[start:end]


def _compared_to_zeroish(text: str, start: int, end: int) -> bool:
    """True if ``text[start:end]`` is compared with 0 or 1 using ``==`` / ``>`` / etc."""
    index = end
    n = len(text)
    while index < n and text[index] in WS_CHARS:
        index += 1
    for op in CMP_OPS:
        if text.startswith(op, index):
            return _literal_is_zeroish(_read_literal(text, index + len(op), reverse=False))
    index = start
    while index > 0 and text[index - 1] in WS_CHARS:
        index -= 1
    for op in CMP_OPS:
        if index >= len(op) and text[index - len(op) : index] == op:
            return _literal_is_zeroish(_read_literal(text, index - len(op) - 1, reverse=True))
    return False


def _yul_cmp_around_call(text: str, start: int) -> bool:
    """True if ``extcodesize(...)`` is an argument of ``iszero`` / ``eq`` / ``lt`` / ``gt``."""
    index = _skip_ws_left(text, start)
    if index > 0 and text[index - 1] == "(":
        name = _ident_before_open_paren(text, index - 1)
        if name is not None and name.lower() in YUL_SIZE_CMP:
            return True
    if index > 0 and text[index - 1] == ",":
        first_arg_end = _skip_ws_left(text, index - 1)
        first_arg_start = _ident_start(text, first_arg_end)
        open_index = _skip_ws_left(text, first_arg_start)
        if open_index > 0 and text[open_index - 1] == "(":
            name = _ident_before_open_paren(text, open_index - 1)
            return name is not None and name.lower() in YUL_SIZE_CMP
    return False


def _is_this_account(args: str) -> bool:
    compact = re.sub(r"\s+", "", args).lower()
    return compact in THIS_ACCOUNT_ARGS


def _lhs_assigned_in(chunk: str) -> str | None:
    matches = list(IDENT_ASSIGN_BEFORE_PATTERN.finditer(chunk))
    if not matches:
        return None
    name = matches[-1].group("name")
    if name.lower() in ASSIGN_SKIP_FOR_SIZE:
        return None
    return name


def _assigned_size_name(source: str, expr_start: int, expr_end: int) -> str | None:
    bound = max(
        source.rfind(";", 0, expr_start),
        source.rfind("{", 0, expr_start),
        source.rfind("}", 0, expr_start),
        source.rfind("\n", 0, expr_start),
    )
    return _lhs_assigned_in(source[bound + 1 : expr_end])


def _name_tested_as_zero_size(text: str, name: str) -> bool:
    escaped = re.escape(name)
    pattern = re.compile(
        rf"(?:iszero\s*\(\s*{escaped}\s*\)"
        rf"|(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])\s*"
        rf"(?:==|!=|>|<|>=|<=)\s*(?:0(?:x0+)?|1)\b"
        rf"|\b(?:0(?:x0+)?|1)\s*(?:==|!=|>|<|>=|<=)\s*"
        rf"(?<![A-Za-z0-9_]){escaped}(?![A-Za-z0-9_])"
        rf"|\b(?:eq|lt|gt|slt|sgt)\s*\(\s*{escaped}\s*,"
        rf"|\b(?:eq|lt|gt|slt|sgt)\s*\(\s*(?:0(?:x0+)?|1)\s*,\s*{escaped}\b)",
        re.IGNORECASE,
    )
    return bool(pattern.search(text))


def _callable_spans(lines: list[str]) -> list[tuple[int, int]]:
    spans = [
        (func.start_line, func.end_line)
        for func in _iter_functions(lines, include_constructors=True)
    ]
    spans.extend((mod.start_line, mod.end_line) for mod in _iter_modifiers(lines))
    return spans


def _span_source(lines: list[str], start_line: int, end_line: int) -> str:
    return "\n".join(
        _without_line_comment(lines[index]) for index in range(start_line - 1, end_line)
    )


def _this_code_length_ranges(source: str) -> list[tuple[int, int]]:
    return [(match.start(), match.end()) for match in THIS_CODE_LENGTH_PATTERN.finditer(source)]


def _detect_extcodesize_eoa_check(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # extcodesize == 0 (and address.code.length == 0) is a popular EOA gate.
    # It is wrong during construction, when the caller has no code yet, and
    # wrong for EIP-7702 delegated accounts, which are EOAs that do have code.
    message = (
        "extcodesize/code.length compared to zero is not a reliable EOA check "
        "(constructors and EIP-7702)."
    )
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        this_ranges = _this_code_length_ranges(source)
        for match in EXTCODESIZE_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args = source[match.end() : close_end - 1]
            if _is_this_account(args):
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            name = _assigned_size_name(source, match.start(), close_end)
            if not (
                _compared_to_zeroish(source, match.start(), close_end)
                or _yul_cmp_around_call(source, match.start())
                or (name is not None and _name_tested_as_zero_size(source, name))
            ):
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A027",
                severity="HIGH",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )
        for match in CODE_LENGTH_PATTERN.finditer(source):
            if any(start <= match.start() < end for start, end in this_ranges):
                continue
            expr_start = _receiver_start(source, match.start())
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            name = _assigned_size_name(source, expr_start, match.end())
            if not (
                _compared_to_zeroish(source, expr_start, match.end())
                or (name is not None and _name_tested_as_zero_size(source, name))
            ):
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A027",
                severity="HIGH",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )


ERC20_TYPE = r"I?ERC20\w*"
ERC20_TYPED_NAME_PATTERN = re.compile(
    rf"\b{ERC20_TYPE}(?:\s+(?:public|private|internal|immutable|constant|memory|calldata|storage))*"
    r"\s+(?P<name>[A-Za-z_]\w*)\s*(?=[,;)=])"
)
ERC20_CAST_PATTERN = re.compile(rf"^{ERC20_TYPE}\s*\(")
ERC20_CALL_PATTERN = re.compile(r"\.\s*(?P<method>transferFrom|transfer|approve)\s*\(")
ERC20_ARG_COUNTS = {"transfer": 2, "transferFrom": 3, "approve": 2}


def _erc20_names(lines: list[str]) -> set[str]:
    """Names declared with an ERC-20 type (IERC20, ERC20, IERC20Metadata, ...)."""
    text = _comment_stripped_source(lines)
    return {match.group("name") for match in ERC20_TYPED_NAME_PATTERN.finditer(text)}


def _is_erc20_receiver(receiver: str, token_names: set[str]) -> bool:
    receiver = receiver.strip()
    return receiver in token_names or bool(ERC20_CAST_PATTERN.match(receiver))


def _is_bare_statement(source: str, start: int, close_end: int) -> bool:
    """True when ``source[start:close_end]`` is a whole expression statement."""
    before = _skip_ws_left(source, start)
    if before > 0 and source[before - 1] not in ";{}":
        return False
    rest = source[close_end:].lstrip()
    return rest.startswith(";")


def _detect_unchecked_erc20_return(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # ERC-20 transfer/transferFrom/approve return a bool. Several real tokens
    # return false on failure instead of reverting, so a call used as a bare
    # statement can fail silently. Only receivers typed as an ERC-20 (or cast
    # with IERC20(...)) count, so ERC-721 transferFrom and ether transfer are
    # left alone.
    token_names = _erc20_names(lines)
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        for match in ERC20_CALL_PATTERN.finditer(source):
            method = match.group("method")
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args = _split_top_level_args(source[match.end() : close_end - 1])
            if len(args) != ERC20_ARG_COUNTS[method]:
                continue
            receiver_start = _receiver_start(source, match.start())
            if not _is_erc20_receiver(source[receiver_start : match.start()], token_names):
                continue
            if not _is_bare_statement(source, receiver_start, close_end):
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A028",
                severity="MEDIUM",
                message=(
                    f"ERC-20 {method}() return value is ignored; some tokens return false "
                    "instead of reverting. Use SafeERC20 or check the result."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


UNLIMITED_AMOUNT_PATTERN = re.compile(
    r"^(?:"
    r"type\s*\(\s*uint(?:256)?\s*\)\s*\.\s*max(?:\s*-\s*1)?"
    r"|~\s*uint(?:256)?\s*\(\s*0\s*\)"
    r"|2\s*\*\*\s*256\s*-\s*1"
    r"|0x[fF]{64}"
    r"|uint(?:256)?\s*\(\s*-\s*1\s*\)"
    r")$",
    re.IGNORECASE,
)
SIMPLE_NAME_PATTERN = re.compile(r"^[A-Za-z_]\w*$")
NAME_ASSIGN_PATTERN = re.compile(
    r"\b(?P<name>[A-Za-z_]\w*)\s*=(?!=)\s*(?P<value>[^;]+);"
)


def _unwrap_parens(text: str) -> str:
    """Strip a wrapping ``(...)`` that covers the whole expression."""
    text = " ".join(text.split())
    while len(text) >= 2 and text[0] == "(" and text[-1] == ")":
        depth = 0
        wraps = True
        for index, char in enumerate(text):
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and index != len(text) - 1:
                    wraps = False
                    break
        if not wraps or depth != 0:
            break
        text = text[1:-1].strip()
    return text


def _is_unlimited_amount(text: str) -> bool:
    return bool(UNLIMITED_AMOUNT_PATTERN.fullmatch(_unwrap_parens(text)))


def _unlimited_names(source: str) -> set[str]:
    """Names assigned an unlimited uint (``type(uint256).max``, ``~uint256(0)``, ...)."""
    return {
        match.group("name")
        for match in NAME_ASSIGN_PATTERN.finditer(source)
        if _is_unlimited_amount(match.group("value"))
    }


def _detect_unlimited_erc20_approve(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # approve(spender, type(uint256).max) (and the usual aliases) grants a
    # spender the whole balance, including tokens received later. A finite
    # amount, or a permit with a deadline, keeps the allowance bounded.
    token_names = _erc20_names(lines)
    unlimited = _unlimited_names(_comment_stripped_source(lines))
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        for match in ERC20_CALL_PATTERN.finditer(source):
            if match.group("method") != "approve":
                continue
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args = _split_top_level_args(source[match.end() : close_end - 1])
            if len(args) != 2:
                continue
            receiver_start = _receiver_start(source, match.start())
            if not _is_erc20_receiver(source[receiver_start : match.start()], token_names):
                continue
            amount = _unwrap_parens(args[1])
            if not (
                _is_unlimited_amount(amount)
                or (SIMPLE_NAME_PATTERN.fullmatch(amount) and amount in unlimited)
            ):
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A030",
                severity="MEDIUM",
                message=(
                    "ERC-20 approve() uses an unlimited allowance; a compromised spender "
                    "can drain the balance. Approve a finite amount or use a permit "
                    "with a deadline."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


DYNAMIC_ARRAY_STATE_PATTERN = re.compile(
    r"\b(?:address|bool|string|bytes(?:[1-9]|[12]\d|3[0-2])?|bytes|u?int(?:\d+)?|[A-Z]\w*)"
    r"(?:\s+payable)?"
    r"(?:\s+(?:public|private|internal))*"
    r"\s*\[\s*\]"
    r"(?:\s+(?:public|private|internal))*"
    r"\s+(?P<name>[A-Za-z_]\w*)"
    r"\s*;",
    re.IGNORECASE,
)
MAPPING_TO_ARRAY_STATE_PATTERN = re.compile(
    r"\bmapping\s*\([^;]*?=>\s*"
    r"(?:address|bool|string|bytes(?:[1-9]|[12]\d|3[0-2])?|bytes|u?int(?:\d+)?|[A-Z]\w*)"
    r"(?:\s+payable)?"
    r"\s*\[\s*\]\s*\)"
    r"(?:\s+(?:public|private|internal))*"
    r"\s+(?P<name>[A-Za-z_]\w*)"
    r"\s*;",
    re.IGNORECASE | re.DOTALL,
)
LOOP_CAP_NAME_PATTERN = re.compile(
    r"\b(?:MAX|LIMIT|CAP|BOUND|BATCH|PAGE|CHUNK|PAGE_SIZE)\w*\b",
    re.IGNORECASE,
)
LOOP_CAP_CALL_PATTERN = re.compile(r"\b(?:min|Math\.min)\s*\(", re.IGNORECASE)
NONTRIVIAL_INT_PATTERN = re.compile(r"(?<![A-Za-z0-9_.])[2-9]\d*(?![A-Za-z0-9_])")
LENGTH_ACCESS_FMT = (
    r"(?<![A-Za-z0-9_]){name}(?![A-Za-z0-9_])"
    r"(?:\s*\[[^\]]*\])?"
    r"\s*\.\s*length\b"
)


def _storage_array_names(lines: list[str]) -> set[str]:
    """State variable names that are dynamic arrays (or mappings onto arrays)."""
    names: set[str] = set()
    for raw in _state_level_lines(lines):
        lowered = raw.lower()
        if any(token in lowered for token in ("function", "event", "error", "modifier", "using")):
            continue
        if re.search(r"\b(?:memory|calldata|storage)\b", raw):
            continue
        for match in DYNAMIC_ARRAY_STATE_PATTERN.finditer(raw):
            names.add(match.group("name"))
        for match in MAPPING_TO_ARRAY_STATE_PATTERN.finditer(raw):
            names.add(match.group("name"))
    return names


def _split_top_level(text: str, sep: str) -> list[str]:
    """Split ``text`` on ``sep`` that is not inside nested ``()[]{}``."""
    parts: list[str] = []
    depth = 0
    current: list[str] = []
    for char in text:
        if char in "([{":
            depth += 1
            current.append(char)
        elif char in ")]}":
            depth -= 1
            current.append(char)
        elif char == sep and depth == 0:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def _iter_loop_headers(source: str) -> Iterator[tuple[int, str, str]]:
    """Yield ``(start, kind, inside_parens)`` for each ``for`` / ``while``."""
    for kind in ("for", "while"):
        for match in re.finditer(rf"\b{kind}\s*\(", source):
            inner = _extract_paren_args(source, match.end() - 1)
            if inner is None:
                continue
            yield match.start(), kind, inner


def _loop_condition(kind: str, inner: str) -> str:
    if kind == "while":
        return inner
    parts = _split_top_level(inner, ";")
    if len(parts) >= 2:
        return parts[1]
    return inner


def _loop_bound_text(kind: str, inner: str) -> str:
    """Text that can mention ``.length`` as a loop bound (header or condition)."""
    if kind == "while":
        return inner
    return inner


def _storage_length_in(text: str, array_names: set[str]) -> str | None:
    for name in sorted(array_names, key=len, reverse=True):
        if re.search(LENGTH_ACCESS_FMT.format(name=re.escape(name)), text):
            return name
    return None


def _loop_condition_has_cap(cond: str) -> bool:
    """True if the condition also limits iterations (a max, min(), or batch size)."""
    if LOOP_CAP_NAME_PATTERN.search(cond) or LOOP_CAP_CALL_PATTERN.search(cond):
        return True
    return bool(("&&" in cond or "||" in cond) and NONTRIVIAL_INT_PATTERN.search(cond))


def _detect_unbounded_storage_loop(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A for/while whose bound is a storage array's .length grows with every
    # push. Past a point the transaction runs out of gas and the function
    # cannot be called. View/pure reads are skipped; a cap in the condition
    # (MAX, min(), or `&& i < 50`) is treated as a batch.
    array_names = _storage_array_names(lines)
    if not array_names:
        return
    for func in _iter_functions(lines, include_constructors=True):
        if func.is_view_or_pure:
            continue
        source = _function_source(lines, func)
        for start, kind, inner in _iter_loop_headers(source):
            bound = _loop_bound_text(kind, inner)
            name = _storage_length_in(bound, array_names)
            if name is None:
                continue
            if _loop_condition_has_cap(_loop_condition(kind, inner)):
                continue
            line_no = func.start_line + source[:start].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A029",
                severity="HIGH",
                message=(
                    f'Unbounded loop over storage array "{name}" in a state-changing '
                    "function; a long list can run out of gas."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


def _detect_floating_pragma(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A floating pragma lets each build pick a different compiler, so the
    # bytecode that was tested and audited may not be the one deployed.
    # Deployable sources should pin one version. Tests, scripts and mocks are
    # skipped, and so are interface-only files, which are meant to be shared
    # across compiler versions.
    if _is_non_production_file(file_path):
        return
    if not any(CONTRACT_OR_LIBRARY_PATTERN.match(_without_line_comment(raw)) for raw in lines):
        return
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        match = SOLIDITY_PRAGMA_PATTERN.match(_without_line_comment(line))
        if not match:
            continue
        spec = match.group("spec").strip()
        reason = _floating_reason(spec)
        if reason is None:
            continue
        message = f"Floating pragma \"{spec}\" {reason}; pin an exact compiler version"
        version = VERSION_NUMBER_PATTERN.search(spec)
        if version:
            message += f" (for example {version.group(0)})"
        yield Finding(
            file_path=file_path,
            line_number=idx,
            code="A023",
            severity="LOW",
            message=message + ".",
            line_text=line.rstrip(),
        )



ERC4626_TYPE = r"I?ERC4626\w*"
ERC4626_TYPED_NAME_PATTERN = re.compile(
    rf"\b{ERC4626_TYPE}(?:\s+(?:public|private|internal|immutable|constant|memory|calldata|storage))*"
    r"\s+(?P<name>[A-Za-z_]\w*)\s*(?=[,;)=])"
)
ERC4626_CAST_PATTERN = re.compile(rf"^{ERC4626_TYPE}\s*\(")
ERC4626_CALL_PATTERN = re.compile(
    r"\.\s*(?P<method>deposit|mint|withdraw|redeem)\s*(?:\{[^}]*\})?\s*\(",
    re.IGNORECASE,
)
ERC4626_ARG_COUNTS = {"deposit": 2, "mint": 2, "withdraw": 3, "redeem": 3}


def _erc4626_names(lines: list[str]) -> set[str]:
    """Names declared with an ERC-4626 type (IERC4626, ERC4626, ...)."""
    text = _comment_stripped_source(lines)
    return {match.group("name") for match in ERC4626_TYPED_NAME_PATTERN.finditer(text)}


def _is_erc4626_receiver(receiver: str, vault_names: set[str]) -> bool:
    receiver = receiver.strip()
    return receiver in vault_names or bool(ERC4626_CAST_PATTERN.match(receiver))


def _detect_unchecked_erc4626_return(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # deposit/mint/withdraw/redeem return the shares or assets actually
    # moved. A bare call, or a result that is never compared to a minimum,
    # has no slippage bound. Returning the value is left alone — the caller
    # may check it. Only IERC4626-typed receivers (or an IERC4626(...)
    # cast) count, so unrelated mint/deposit helpers stay quiet.
    vault_names = _erc4626_names(lines)
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        for match in ERC4626_CALL_PATTERN.finditer(source):
            method = match.group("method").lower()
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args = _split_top_level_args(source[match.end() : close_end - 1])
            if len(args) != ERC4626_ARG_COUNTS[method]:
                continue
            receiver_start = _receiver_start(source, match.start())
            if not _is_erc4626_receiver(source[receiver_start : match.start()], vault_names):
                continue
            if _expr_is_bounded(source, receiver_start, close_end):
                continue
            name = _assigned_name_before(source, receiver_start)
            if name and (
                _name_is_bounded(source[close_end:], name)
                or _name_is_returned(source[close_end:], name)
            ):
                continue
            # Bare statements, unused assignments, and uses like
            # credit += vault.deposit(...) all lack a min check.
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A041",
                severity="HIGH",
                message=(
                    f"ERC-4626 {method}() return value is ignored, so the shares or "
                    "assets received are never checked. Require a caller-chosen minimum."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


ADDRESS_WRAP_PATTERN = re.compile(r"^address\s*\(\s*(?P<name>[A-Za-z_]\w*)\s*\)$")


def _spender_ident(spender: str) -> str | None:
    """Plain name behind an approve spender (``router`` or ``address(router)``)."""
    spender = _unwrap_parens(spender)
    match = ADDRESS_WRAP_PATTERN.match(spender)
    if match:
        spender = match.group("name")
    if not SIMPLE_NAME_PATTERN.fullmatch(spender) or spender == "this":
        return None
    return spender


def _spender_is_called(text: str, name: str) -> bool:
    """True if ``text`` calls a method on ``name`` (``name.f(`` or ``I(name).f(``)."""
    escaped = re.escape(name)
    pattern = re.compile(
        rf"(?:(?<![\w.]){escaped}|\(\s*{escaped}\s*\))\s*\.\s*[A-Za-z_]\w*\s*(?:\{{[^}}]*\}})?\s*\("
    )
    return bool(pattern.search(text))


def _zero_approves(
    source: str, token_names: set[str]
) -> list[tuple[int, str, str]]:
    """(offset, token, spender) for every ``token.approve(spender, 0)`` in ``source``."""
    resets = []
    for match in ERC20_CALL_PATTERN.finditer(source):
        if match.group("method") != "approve":
            continue
        close_end = _close_paren_end(source, match.end() - 1)
        if close_end is None:
            continue
        args = _split_top_level_args(source[match.end() : close_end - 1])
        if len(args) != 2 or not _is_zero_amount(args[1]):
            continue
        receiver_start = _receiver_start(source, match.start())
        receiver = source[receiver_start : match.start()]
        if not _is_erc20_receiver(receiver, token_names):
            continue
        spender = _spender_ident(args[0])
        if spender:
            resets.append((match.start(), _compact_ident(receiver), spender))
    return resets


def _detect_approve_without_zero_reset(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # USDT and a few other tokens revert approve() when the current allowance
    # is non-zero. Approving a router and then calling it can leave a small
    # leftover allowance (the router pulled less), and the next approve on the
    # same pair reverts forever. Only approve-then-call flows count, so a
    # plain allowance setter stays quiet; a zero approve on the same token
    # and spender anywhere in the function (before or after) is enough.
    token_names = _erc20_names(lines)
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        resets = _zero_approves(source, token_names)
        for match in ERC20_CALL_PATTERN.finditer(source):
            if match.group("method") != "approve":
                continue
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args = _split_top_level_args(source[match.end() : close_end - 1])
            if len(args) != 2 or _is_zero_amount(args[1]):
                continue
            receiver_start = _receiver_start(source, match.start())
            receiver = source[receiver_start : match.start()]
            if not _is_erc20_receiver(receiver, token_names):
                continue
            spender = _spender_ident(args[0])
            if spender is None or not _spender_is_called(source[close_end:], spender):
                continue
            token = _compact_ident(receiver)
            # A reset before the approve, or one after the spender call that
            # clears whatever it left, both keep the next approve safe.
            if any(
                offset != match.start() and reset_token == token and reset_spender == spender
                for offset, reset_token, reset_spender in resets
            ):
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A042",
                severity="MEDIUM",
                message=(
                    "ERC-20 approve() to a non-zero amount before calling the spender, "
                    "with no approve(spender, 0) first; USDT-style tokens revert once a "
                    "leftover allowance remains. Reset to 0 first or use forceApprove."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )



def _erc721_markers() -> tuple[str, ...]:
    return (
        "tokenURI",
        "ownerOf(",
        "setApprovalForAll",
        "getApproved(",
        "isApprovedForAll",
        "IERC721",
        "ERC721",
        "safeTransferFrom",
        "_safeMint",
    )


def _contract_looks_like_erc721(lines: list[str], info: _ContractInfo) -> bool:
    """True when this contract, not the rest of the file, looks like ERC-721."""
    if any("721" in base for base in info.bases):
        return True
    text = "\n".join(_code_only_lines(lines[info.start_line - 1 : info.end_line]))
    return any(marker in text for marker in _erc721_markers())


def _preceded_by_function(source: str, offset: int) -> bool:
    """True when this call is a function header, not a use site."""
    return bool(re.search(r"\bfunction\s+$", source[:offset]))


_UNSAFE_ERC721_MINT = re.compile(r"(?<![\w])_mint\s*\(")
_UNSAFE_ERC721_TRANSFER = re.compile(r"(?<![\w])transferFrom\s*\(")


def _detect_unsafe_erc721_transfer(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A contract that `_mint`s or `transferFrom`s an NFT to an arbitrary
    # receiver can send the token to a contract with no onERC721Received,
    # and the token is then stuck. `_safeMint` / `safeTransferFrom` stay
    # quiet, as do ERC-20 `_mint` or `transferFrom` in a neighbouring
    # contract in the same file.
    for info in _iter_contracts(lines):
        if not _contract_looks_like_erc721(lines, info):
            continue
        source = "\n".join(_code_only_lines(lines[info.start_line - 1 : info.end_line]))
        for pattern, kind in (
            (_UNSAFE_ERC721_MINT, "_mint()"),
            (_UNSAFE_ERC721_TRANSFER, "transferFrom()"),
        ):
            for match in pattern.finditer(source):
                if _preceded_by_function(source, match.start()):
                    continue
                line_no = info.start_line + source[: match.start()].count("\n")
                if ignore_next_lines and line_no in ignore_next_lines:
                    continue
                raw = lines[line_no - 1].rstrip() if 0 < line_no <= len(lines) else ""
                yield Finding(
                    file_path=file_path,
                    line_number=line_no,
                    code="A043",
                    severity="HIGH",
                    message=(
                        f"ERC-721 {kind} sends to an arbitrary receiver; a contract without "
                        "onERC721Received will be unable to recover the token. Use "
                        "_safeMint() or safeTransferFrom()."
                    ),
                    line_text=raw,
                )

ERC20_PULL_PATTERN = re.compile(r"\.\s*(?P<method>transferFrom|safeTransferFrom)\s*\(")
SAFE_TRANSFER_LIBS = frozenset({"SafeERC20", "SafeTransferLib", "TransferHelper"})
PERMIT_OWNER_FMT = r"\.\s*permit\s*\(\s*{name}\s*,"
FROM_SENDER_CHECK_FMT = (
    rf"\b{{name}}\s*(?:==|!=)\s*{SENDER_EXPR}|{SENDER_EXPR}\s*(?:==|!=)\s*{{name}}\b"
)


def _pull_from_arg(receiver: str, args: list[str], token_names: set[str]) -> str | None:
    """The ``from`` argument of an ERC-20 pull, or ``None`` if this is not one."""
    receiver = receiver.strip()
    if receiver in SAFE_TRANSFER_LIBS and len(args) == 4:
        return args[1]
    if len(args) == 3 and _is_erc20_receiver(receiver, token_names):
        return args[0]
    return None


def _owner_is_bound(body: str, name: str) -> bool:
    """True when the body ties ``name`` to the caller or to a permit signature."""
    escaped = re.escape(name)
    if re.search(FROM_SENDER_CHECK_FMT.format(name=escaped), body):
        return True
    return bool(re.search(PERMIT_OWNER_FMT.format(name=escaped), body))


def _detect_arbitrary_from_transfer(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A public `transferFrom(from, ...)` where `from` is just a parameter
    # lets anyone pull tokens from every user who approved this contract.
    # The caller has to be tied to `from` (msg.sender, a permit signed by
    # `from`) or the function has to be restricted.
    token_names = _erc20_names(lines)
    code_lines = _code_only_lines(lines)
    for func in _iter_functions(lines):
        if func.visibility in {"internal", "private"} or func.is_view_or_pure:
            continue
        if any(ACCESS_MODIFIER_PATTERN.fullmatch(mod) for mod in func.modifiers):
            continue
        params = set(_address_param_names(_callable_params(func.header)))
        if not params:
            continue
        source = "\n".join(code_lines[func.start_line - 1 : func.end_line])
        if SENDER_GUARD_PATTERN.search(source.replace("_msgSender()", "msg.sender")) and not any(
            re.search(FROM_SENDER_CHECK_FMT.format(name=re.escape(name)), source)
            for name in params
        ):
            # An owner / role check guards the whole function.
            continue
        for match in ERC20_PULL_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args = _split_top_level_args(source[match.end() : close_end - 1])
            receiver = source[_receiver_start(source, match.start()) : match.start()]
            from_arg = _pull_from_arg(receiver, args, token_names)
            if from_arg is None:
                continue
            name = _unwrap_parens(from_arg)
            if name not in params or _owner_is_bound(source, name):
                continue
            line_no = func.start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            method = match.group("method")
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A044",
                severity="HIGH",
                message=(
                    f"ERC-20 {method}() pulls from \"{name}\", a caller-supplied address; "
                    "anyone can drain users who approved this contract. Pull from "
                    "msg.sender or require msg.sender == "
                    f"{name}."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


DELEGATECALL_SITE_PATTERN = re.compile(
    r"\.\s*delegatecall\s*(?:\{[^}]*\})?\s*\(", re.IGNORECASE
)
TARGET_EQ_FMT = (
    r"\b{name}\s*(?:==|!=)\s*|\b(?:require|if)\s*\(\s*\w+(?:\[\s*{name}\s*\]|\s*\(\s*{name}\s*\))"
)
ADDRESS_WRAP = re.compile(r"^address\s*\(\s*([A-Za-z_]\w*)\s*\)$", re.IGNORECASE)


def _delegatecall_target_name(receiver: str) -> str:
    """Bare identifier a `.delegatecall` was made on, if the receiver is that simple."""
    text = _unwrap_parens(receiver)
    wrapped = ADDRESS_WRAP.fullmatch(text)
    if wrapped:
        return wrapped.group(1)
    if re.fullmatch(r"[A-Za-z_]\w*", text):
        return text
    return ""


def _target_is_bound(body: str, name: str) -> bool:
    """True when the body checks ``name`` against a stored or listed implementation."""
    return bool(re.search(TARGET_EQ_FMT.format(name=re.escape(name)), body))


def _detect_arbitrary_delegatecall_target(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A public `target.delegatecall(...)` where `target` is just a parameter
    # lets a caller run any code against this contract's storage. The target
    # has to be compared to a stored implementation or listed, or the
    # function has to be restricted.
    code_lines = _code_only_lines(lines)
    for func in _iter_functions(lines):
        if func.visibility in {"internal", "private"} or func.is_view_or_pure:
            continue
        if any(ACCESS_MODIFIER_PATTERN.fullmatch(mod) for mod in func.modifiers):
            continue
        params = set(_address_param_names(_callable_params(func.header)))
        if not params:
            continue
        source = "\n".join(code_lines[func.start_line - 1 : func.end_line])
        if SENDER_GUARD_PATTERN.search(source.replace("_msgSender()", "msg.sender")) and not any(
            re.search(TARGET_EQ_FMT.format(name=re.escape(name)), source) for name in params
        ):
            continue
        for match in DELEGATECALL_SITE_PATTERN.finditer(source):
            receiver = source[_receiver_start(source, match.start()) : match.start()]
            name = _delegatecall_target_name(receiver)
            if name not in params or _target_is_bound(source, name):
                continue
            line_no = func.start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A045",
                severity="HIGH",
                message=(
                    f'delegatecall target "{name}" is a caller-supplied address; '
                    "anyone can run arbitrary code against this contract's storage. "
                    f"Delegatecall a stored implementation, or require {name} is on a "
                    "trusted list."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


PERMIT_TRY_BEFORE = re.compile(r"\btry\s*$")
ALLOWANCE_READ_PATTERN = re.compile(r"\.\s*allowance\s*\(")


def _detect_unguarded_permit(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A permit signature is public once it sits in the mempool. Anyone can
    # submit it to the token first, which burns the nonce, and then the
    # contract's own permit() reverts and takes the whole call with it.
    # Wrapping the permit in try/catch, or checking the allowance first,
    # keeps the call going because the allowance is already in place.
    code_lines = _code_only_lines(lines)
    for func in _iter_functions(lines):
        if func.is_view_or_pure:
            continue
        source = "\n".join(code_lines[func.start_line - 1 : func.end_line])
        if ALLOWANCE_READ_PATTERN.search(source):
            continue
        for match in PERMIT_CALL_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args = _split_top_level_args(source[match.end() : close_end - 1])
            if len(args) not in _PERMIT_DEADLINE_SLOTS:
                continue
            start = _receiver_start(source, match.start())
            receiver = source[start : match.start()].strip()
            if not receiver or receiver in {"super", "this"}:
                continue
            if PERMIT_TRY_BEFORE.search(source[:start]):
                continue
            line_no = func.start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A046",
                severity="MEDIUM",
                message=(
                    "permit() is called without try/catch or an allowance check; anyone "
                    "who copies the signature from the mempool can use it first and make "
                    "this call revert. Wrap it in try/catch and fall back to the allowance."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )



UINT_PARAM_NAME_PATTERN = re.compile(
    r"\b(?:u?int)(?:\d+)?(?!\s*\[)"
    r"(?:\s+(?:memory|calldata|storage))?"
    r"\s+(?P<name>[A-Za-z_]\w*)",
    re.IGNORECASE,
)
UNCHECKED_OPEN_PATTERN = re.compile(r"\bunchecked\s*\{")
# Binary minus or minus-assign. A doubled minus is a decrement.
SUBTRACTION_PATTERN = re.compile(r"(?<![-=<>!])-(?![-=])|\-=(?!=)")
IDENT_AFTER_PATTERN = re.compile(r"\s*([A-Za-z_]\w*)")
GUARD_STMT_PATTERN = re.compile(r"\b(?:require|assert|if)\s*\(")


def _uint_param_names(params: str) -> tuple[str, ...]:
    """Integer argument names from a Solidity parameter list."""
    return tuple(match.group("name") for match in UINT_PARAM_NAME_PATTERN.finditer(params))


def _unchecked_block_spans(source: str) -> Iterator[tuple[int, int]]:
    """(start, end) offsets of the body of each unchecked block in source."""
    for match in UNCHECKED_OPEN_PATTERN.finditer(source):
        open_index = source.index("{", match.start())
        body = _extract_brace_body(source, open_index)
        if body is None:
            continue
        yield open_index + 1, open_index + 1 + len(body)


def _subtracted_names(block: str) -> Iterator[tuple[int, str]]:
    """(offset, name) for each identifier subtracted in block, e.g. a - b or a -= b."""
    for match in SUBTRACTION_PATTERN.finditer(block):
        tail = IDENT_AFTER_PATTERN.match(block, match.end())
        if tail:
            yield match.start(), tail.group(1)


def _bound_checked_before(source: str, name: str, offset: int) -> bool:
    """True if a require / assert / if before offset compares name with <, <=, >, or >=."""
    for match in GUARD_STMT_PATTERN.finditer(source, 0, offset):
        open_index = source.index("(", match.start())
        close_end = _close_paren_end(source, open_index)
        if close_end is None or close_end > offset:
            continue
        if _name_is_bounded(source[open_index + 1 : close_end - 1], name):
            return True
    return False


def _detect_unchecked_param_subtraction(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Solidity 0.8 wraps subtraction in unchecked blocks, so balance - amount
    # silently becomes a huge number when amount is larger than balance.
    # If amount comes from the caller and no require / assert / if compared
    # it before the subtraction, flag the line.
    code_lines = _code_only_lines(lines)
    for func in _iter_functions(lines):
        params = set(_uint_param_names(_callable_params(func.header)))
        if not params:
            continue
        source = "\n".join(code_lines[func.start_line - 1 : func.end_line])
        reported: set[int] = set()
        for start, end in _unchecked_block_spans(source):
            block = source[start:end]
            for rel, name in _subtracted_names(block):
                if name not in params:
                    continue
                offset = start + rel
                if _bound_checked_before(source, name, offset):
                    continue
                line_no = func.start_line + source[:offset].count("\n")
                if line_no in reported:
                    continue
                if ignore_next_lines and line_no in ignore_next_lines:
                    continue
                reported.add(line_no)
                yield Finding(
                    file_path=file_path,
                    line_number=line_no,
                    code="A047",
                    severity="MEDIUM",
                    message=(
                        f'"{name}" is subtracted inside an unchecked block with no earlier '
                        "bound check; a caller can pass a value larger than the left side "
                        f"and the result wraps to a huge number. require the left side is "
                        f">= {name} before the unchecked block."
                    ),
                    line_text=lines[line_no - 1].rstrip(),
                )


DIVIDE_THEN_MULTIPLY_PATTERN = re.compile(
    r"(?<![/*])/(?![/*=])\s*"
    r"(?P<divisor>\([^()]*\)|[\w.\[\]]+(?:\([^()]*\))?)"
    r"\s*\*(?![*=])\s*(?P<factor>\([^()]*\)|[\w.\[\]]+(?:\([^()]*\))?)"
)
PAREN_DIVISION_THEN_MULTIPLY_PATTERN = re.compile(
    r"\(\s*[\w.\[\]]+(?:\([^()]*\))?\s*(?<![/*])/(?![/*=])\s*"
    r"[\w.\[\]]+(?:\([^()]*\))?\s*\)\s*\*(?![*=])"
)


def _detect_division_before_multiplication(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # a / b * c rounds a / b down first and then scales the lost remainder up.
    # a * c / b keeps the precision. x / unit * unit is an intended round-down,
    # so a factor equal to the divisor is left alone.
    for idx, code in enumerate(_code_only_lines(lines), start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        stripped = code.lstrip()
        if stripped.startswith(("pragma ", "import ")):
            continue
        hit = PAREN_DIVISION_THEN_MULTIPLY_PATTERN.search(code)
        if hit is None:
            for match in DIVIDE_THEN_MULTIPLY_PATTERN.finditer(code):
                if match.group("divisor") != match.group("factor"):
                    hit = match
                    break
        if hit is None:
            continue
        yield Finding(
            file_path=file_path,
            line_number=idx,
            code="A048",
            severity="MEDIUM",
            message=(
                "A division is multiplied afterwards, so the quotient is rounded down "
                "before it is scaled up and precision is lost. Multiply first and "
                "divide last, e.g. a * c / b, or use a mulDiv helper."
            ),
            line_text=lines[idx - 1].rstrip(),
        )


# `block.timestamp` or `block.timestamp + 15 minutes` as the whole deadline value.
NOW_AS_DEADLINE_PATTERN = re.compile(
    r"block\s*\.\s*timestamp"
    r"(?:\s*\+\s*[\w.]+(?:\s+(?:seconds|minutes|hours|days|weeks))?)?"
)


def _is_timestamp_deadline(value: str) -> bool:
    return NOW_AS_DEADLINE_PATTERN.fullmatch(value.strip()) is not None


def _v3_literal_has_timestamp_deadline(text: str) -> bool:
    field = DEADLINE_FIELD_PATTERN.search(text)
    return bool(field and _is_timestamp_deadline(field.group("value")))


def _detect_timestamp_deadline(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A swap deadline guards against a transaction that waits in the mempool.
    # block.timestamp is read when the call runs, so a deadline built from it
    # is always met and protects nothing. Same call shapes as A038: V2 takes the
    # deadline as the last argument, V3 as a field on the params struct.
    message = (
        "block.timestamp is passed as the deadline of a swap; it is read when the call "
        "runs, so the deadline is always met and cannot cancel a transaction that sat "
        "in the mempool. Take the deadline from the caller instead."
    )
    code_lines = _code_only_lines(lines)
    for start_line, end_line in _callable_spans(lines):
        source = "\n".join(code_lines[start_line - 1 : end_line])
        hits: set[int] = set()
        call_spans: list[tuple[int, int]] = []
        for match in SWAP_DEADLINE_CALL_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args_text = source[match.end() : close_end - 1]
            if match.group("method").lower().startswith("exact"):
                flagged = _v3_literal_has_timestamp_deadline(args_text)
            else:
                args = _split_top_level_args(args_text)
                flagged = len(args) in (4, 5) and _is_timestamp_deadline(args[-1])
            if flagged:
                hits.add(match.start())
                call_spans.append((match.start(), close_end))
        for match in SWAP_PARAMS_LITERAL_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.start("open"))
            if close_end is None:
                continue
            if any(lo <= match.start() < hi for lo, hi in call_spans):
                continue
            if _v3_literal_has_timestamp_deadline(source[match.end() : close_end]):
                hits.add(match.start())
        # A literal inside a flagged call is part of that call; report the call once.
        hit_lines = {start_line + source[:offset].count("\n") for offset in hits}
        for line_no in sorted(hit_lines):
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A049",
                severity="MEDIUM",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )


# A bare identifier, such as the "amount" in transferFrom(msg.sender, address(this), amount).
BARE_NAME_PATTERN = re.compile(r"[A-Za-z_]\w*")


def _credit_pattern(name: str) -> re.Pattern[str]:
    # The pulled amount being booked: "+= amount", "_mint(to, amount)", "map[k] = ... amount",
    # or "total = total + amount".
    escaped = re.escape(name)
    return re.compile(
        rf"\+=\s*{escaped}\b"
        rf"|\b_?mint\s*\([^;]*\b{escaped}\b"
        rf"|\]\s*=\s*[^;=]*\b{escaped}\b"
        rf"|\b\w+\s*=\s*\w+(?:\[[^\]]*\])*\s*\+\s*{escaped}\b"
    )


def _detect_fee_on_transfer_credit(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A token that takes a fee on transfer (or rebases) delivers less than the
    # amount that was asked for. Booking the argument as the deposit then
    # credits value the contract never received. A balanceOf read in the same
    # function is treated as a before/after measurement and keeps the check quiet.
    message = (
        "The amount argument is credited after transferFrom, but a fee-on-transfer "
        "token delivers less than that. Measure the balance before and after the "
        "transfer and credit the difference."
    )
    for start_line, end_line in _callable_spans(lines):
        source = _span_source(lines, start_line, end_line)
        if re.search(r"\.\s*balanceOf\s*\(", source):
            continue
        body_open = source.find("{")
        header = source[:body_open] if body_open != -1 else ""
        for match in INBOUND_TRANSFER_FROM_PATTERN.finditer(source):
            close_end = _close_paren_end(source, match.end() - 1)
            if close_end is None:
                continue
            args = _split_top_level_args(source[match.end() : close_end - 1])
            if len(args) != 3 or not _is_this_account(args[1]):
                continue
            amount = args[2].strip()
            if not BARE_NAME_PATTERN.fullmatch(amount):
                continue
            if not re.search(rf"\b{re.escape(amount)}\b", header):
                continue
            if _credit_pattern(amount).search(source, close_end) is None:
                continue
            line_no = start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A050",
                severity="MEDIUM",
                message=message,
                line_text=lines[line_no - 1].rstrip(),
            )


# A low-level call that fixes how much gas is forwarded: target.call{gas: 50000}(...),
# with optional value, and the older target.call.gas(50000)(...) form.
FIXED_GAS_CALL_PATTERN = re.compile(
    r"\.\s*(?:call|delegatecall|staticcall)\s*"
    r"(?:\{\s*(?:value\s*:\s*[^,}]+,\s*)?gas\s*:\s*"
    r"(?P<opt>[0-9][0-9_]*(?:\s*\*\*\s*[0-9]+)?(?:\s*\*\s*[0-9][0-9_]*)?)\s*(?:,[^}]*)?\}"
    r"|\.\s*gas\s*\(\s*(?P<legacy>[0-9][0-9_]*)\s*\))"
)


def _detect_fixed_gas_call(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A fixed gas amount baked into a call breaks when an opcode's gas cost
    # changes in a hard fork, or when the callee needs more gas than expected.
    # A gas value that comes from a variable or gasleft() is left alone.
    message = (
        "low-level call forwards a hardcoded amount of gas; a hard fork that "
        "changes gas costs can make it fail. Drop the gas option, or compute it."
    )
    for idx, line in enumerate(lines, start=1):
        if ignore_next_lines and idx in ignore_next_lines:
            continue
        code = _without_line_comment(line)
        if not FIXED_GAS_CALL_PATTERN.search(code):
            continue
        yield Finding(
            file_path=file_path,
            line_number=idx,
            code="A051",
            severity="LOW",
            message=message,
            line_text=line.rstrip(),
        )


# A sized integer parameter, e.g. "uint256 amount" or "int64 delta" (no arrays).
SIZED_INT_PARAM_PATTERN = re.compile(
    r"\b(?P<kind>u?int)(?P<bits>\d*)(?!\s*\[)"
    r"(?:\s+(?:memory|calldata|storage))?"
    r"\s+(?P<name>[A-Za-z_]\w*)"
)
# An explicit cast to a sized integer around a bare name, e.g. uint128(amount).
NARROWING_CAST_PATTERN = re.compile(
    r"\b(?P<kind>u?int)(?P<bits>\d+)\s*\(\s*(?P<name>[A-Za-z_]\w*)\s*\)"
)


def _int_param_widths(params: str) -> dict[str, int]:
    """Bit width of each integer argument; a bare uint / int is 256."""
    widths: dict[str, int] = {}
    for match in SIZED_INT_PARAM_PATTERN.finditer(params):
        bits = int(match.group("bits") or 256)
        if 8 <= bits <= 256 and bits % 8 == 0:
            widths[match.group("name")] = bits
    return widths


def _detect_unsafe_param_downcast(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # uint128(amount) keeps only the low 128 bits, even on 0.8, so a large
    # caller-supplied amount turns into a small one without a revert. A
    # require / if that compares the argument before the cast, or a SafeCast
    # helper (which is a call, not a cast), keeps the rule quiet.
    code_lines = _code_only_lines(lines)
    for func in _iter_functions(lines):
        widths = _int_param_widths(_callable_params(func.header))
        if not widths:
            continue
        source = "\n".join(code_lines[func.start_line - 1 : func.end_line])
        params_end = _close_paren_end(source, source.find("("))
        body_start = source.find("{", params_end or 0)
        if params_end is None or body_start < 0:
            continue
        reported: set[int] = set()
        for match in NARROWING_CAST_PATTERN.finditer(source, body_start):
            name = match.group("name")
            source_bits = widths.get(name)
            target_bits = int(match.group("bits"))
            if source_bits is None or target_bits >= source_bits:
                continue
            if _bound_checked_before(source, name, match.start()):
                continue
            line_no = func.start_line + source[: match.start()].count("\n")
            if line_no in reported:
                continue
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            reported.add(line_no)
            target = f"{match.group('kind')}{target_bits}"
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A052",
                severity="MEDIUM",
                message=(
                    f'"{name}" is cast down to {target} without a bound check; '
                    "explicit casts truncate silently, even on 0.8. "
                    f"require {name} <= type({target}).max first, or use SafeCast."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


# 1e18 or 10**18 (and 10 ** uint256(18)), used as if every token had 18 decimals.
HARDCODED_WAD_PATTERN = re.compile(
    r"(?<![A-Za-z0-9_])"
    r"(?:1[eE]18|10\s*\*\*\s*(?:u?int\d*\s*\(\s*18\s*\)|18))"
    r"(?![A-Za-z0-9_])"
)
DECIMALS_CALL_PATTERN = re.compile(r"\.\s*decimals\s*\(")
ETH_UNIT_AFTER_PATTERN = re.compile(r"\s*(?:wei|gwei|ether)\b", re.IGNORECASE)
IERC4626_TYPED_NAME_PATTERN = re.compile(
    r"\bI?ERC4626"
    r"(?:\s+(?:public|private|internal|immutable|constant|memory|calldata|storage))*"
    r"\s+(?P<name>[A-Za-z_]\w*)\s*(?=[,;)=])"
)


def _file_has_token_type(lines: list[str]) -> bool:
    """True when the file declares an ERC-20 or ERC-4626 typed name."""
    if _erc20_names(lines):
        return True
    return bool(IERC4626_TYPED_NAME_PATTERN.search(_comment_stripped_source(lines)))


def _is_eth_unit_scale(source: str, end: int) -> bool:
    return bool(ETH_UNIT_AFTER_PATTERN.match(source, end))


def _used_as_scale(source: str, start: int, end: int) -> bool:
    """True if the match is multiplied or divided, not just mentioned."""
    left = start
    while left > 0 and source[left - 1] in " \t\n(":
        left -= 1
    if left >= 2 and source[left - 2 : left] in ("*=", "/="):
        return True
    if left >= 1 and source[left - 1] in "*/":
        if source[left - 1] == "*" and left >= 2 and source[left - 2] == "*":
            return False
        return True
    right = end
    while right < len(source) and source[right] in " \t\n)":
        right += 1
    if right < len(source) and source[right] in "*/":
        if source[right] == "*" and right + 1 < len(source) and source[right + 1] == "*":
            return False
        return True
    return False


def _detect_hardcoded_token_decimals(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # 1e18 / 10**18 is the 18-decimal scale. Tokens like USDC use 6, so
    # treating every amount as a WAD overstates it. Quiet when the function
    # already calls decimals(), and when the file has no ERC-20 / ERC-4626 type.
    if not _file_has_token_type(lines):
        return
    code_lines = _code_only_lines(lines)
    for func in _iter_functions(lines, include_constructors=True):
        source = "\n".join(code_lines[func.start_line - 1 : func.end_line])
        if DECIMALS_CALL_PATTERN.search(source):
            continue
        reported: set[int] = set()
        for match in HARDCODED_WAD_PATTERN.finditer(source):
            if _is_eth_unit_scale(source, match.end()):
                continue
            if not _used_as_scale(source, match.start(), match.end()):
                continue
            line_no = func.start_line + source[: match.start()].count("\n")
            if line_no in reported:
                continue
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            reported.add(line_no)
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A053",
                severity="MEDIUM",
                message=(
                    "A token amount is scaled with a hardcoded 1e18 / 10**18 instead of "
                    "the token's decimals(); tokens like USDC use 6, so the result is "
                    "wrong by orders of magnitude. Use 10 ** token.decimals() as the scale."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


# Meta-transaction bases that replace msg.sender with _msgSender().
ERC2771_BASE_NAMES = frozenset(
    {
        "ERC2771Context",
        "ERC2771ContextUpgradeable",
        "ERC2771Recipient",
        "BaseRelayRecipient",
    }
)
MSG_SENDER_PATTERN = re.compile(r"(?<![\w.])msg\s*\.\s*sender\b")
# Places that are meant to see the raw caller: the sender overrides themselves
# and a check that the caller is the forwarder.
ERC2771_RAW_SENDER_FUNCTIONS = frozenset({"_msgSender", "_msgData", "_contextSuffixLength"})
FORWARDER_CHECK_PATTERN = re.compile(r"\b(?:isTrustedForwarder|trustedForwarder)\b")


def _detect_erc2771_raw_msg_sender(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Behind a trusted forwarder msg.sender is the forwarder, not the user who
    # signed the request. A contract that opts into ERC-2771 should read
    # _msgSender() everywhere, or relayed calls act as the forwarder.
    contracts = [c for c in _iter_contracts(lines) if c.kind == "contract"]
    if not contracts:
        return
    by_name = {c.name: c for c in contracts}
    code_lines = _code_only_lines(lines)
    functions = list(_iter_functions(lines, include_constructors=True))
    for contract in contracts:
        if contract.name in ERC2771_BASE_NAMES:
            continue
        family = _contract_family_names(contract, by_name)
        if not family & ERC2771_BASE_NAMES:
            continue
        skipped: set[int] = set()
        for func in functions:
            if func.name not in ERC2771_RAW_SENDER_FUNCTIONS:
                continue
            if contract.start_line <= func.start_line <= contract.end_line:
                skipped.update(range(func.start_line, func.end_line + 1))
        for line_no in range(contract.start_line, contract.end_line + 1):
            if line_no in skipped:
                continue
            code = code_lines[line_no - 1]
            if not MSG_SENDER_PATTERN.search(code):
                continue
            if FORWARDER_CHECK_PATTERN.search(code):
                continue
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A054",
                severity="MEDIUM",
                message=(
                    f'Contract "{contract.name}" supports meta-transactions (ERC-2771) but '
                    "reads msg.sender directly; for a relayed call that is the forwarder, "
                    "not the user. Use _msgSender() instead."
                ),
                line_text=lines[line_no - 1].rstrip(),
            )


# Solidity `delete` does not clear mappings. `delete balances` is a no-op, and
# `delete accounts[user]` leaves nested mapping members on the struct in place.
_GROUP_OPEN = {"(": ")", "[": "]", "{": "}"}
_GROUP_CLOSE = {")": "(", "]": "[", "}": "{"}
_TYPE_DECL_LEAD = frozenset(
    {
        "struct",
        "enum",
        "contract",
        "interface",
        "library",
        "function",
        "event",
        "error",
        "modifier",
        "mapping",
    }
)
_TYPE_KEYWORDS = (
    "public",
    "private",
    "internal",
    "storage",
    "memory",
    "calldata",
    "transient",
    "constant",
    "immutable",
)
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
_DELETE_RE = re.compile(r"\bdelete\b")
_MAPPING_RE = re.compile(r"\bmapping\b")
_STRUCT_DEF_RE = re.compile(r"\bstruct\s+(?P<name>[A-Za-z_]\w*)")
_ARRAY_SUFFIX_RE = re.compile(r"\[\s*\]\s*$")
_WORD_BEFORE_RE = re.compile(r"([A-Za-z_]\w*)\s*$")


def _skip_ws(text: str, index: int) -> int:
    n = len(text)
    while index < n and text[index] in " \t\r\n":
        index += 1
    return index


def _skip_balanced(text: str, open_index: int) -> int | None:
    """Index just after the matching closer for ``text[open_index]``, or None."""
    if open_index >= len(text) or text[open_index] not in _GROUP_OPEN:
        return None
    stack = [_GROUP_OPEN[text[open_index]]]
    for index in range(open_index + 1, len(text)):
        char = text[index]
        if char in _GROUP_OPEN:
            stack.append(_GROUP_OPEN[char])
        elif char in _GROUP_CLOSE:
            if not stack or stack[-1] != char:
                return None
            stack.pop()
            if not stack:
                return index + 1
    return None


def _first_top_level_arrow_value(inner: str) -> str:
    """Type after the first ``=>`` at depth 0 in a mapping key/value list."""
    depth = 0
    for index, char in enumerate(inner):
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif depth == 0 and inner.startswith("=>", index):
            return inner[index + 2 :].strip()
    return ""


def _parse_sol_type(text: str, struct_names: set[str]) -> tuple | None:
    """Turn a type string into nested ``(kind, payload)`` tuples."""
    text = text.strip()
    arrays = 0
    while True:
        suffix = _ARRAY_SUFFIX_RE.search(text)
        if suffix is None:
            break
        arrays += 1
        text = text[: suffix.start()].rstrip()
    if text.startswith("mapping"):
        rest = text[len("mapping") :].lstrip()
        if not rest.startswith("("):
            return None
        close = _skip_balanced(rest, 0)
        if close is None:
            return None
        value_raw = _first_top_level_arrow_value(rest[1 : close - 1])
        inner = _parse_sol_type(value_raw, struct_names)
        if inner is None:
            return None
        parsed: tuple = ("mapping", inner)
    else:
        ident = _IDENT_RE.match(text)
        if ident is None:
            return None
        name = ident.group(0)
        parsed = ("struct", name) if name in struct_names else ("other", name)
    for _ in range(arrays):
        parsed = ("array", parsed)
    return parsed


def _peel_indexes(typ: tuple, count: int) -> tuple | None:
    current: tuple | None = typ
    for _ in range(count):
        if current is None or current[0] not in {"mapping", "array"}:
            return None
        current = current[1]
    return current


@dataclass(frozen=True)
class _DeleteTarget:
    line_number: int
    root: str
    root_indexes: int
    fields: tuple[tuple[str, int], ...]


@dataclass
class _DeleteTypes:
    structs: dict[str, dict[str, tuple]]
    variables: dict[str, tuple]
    has_nested_mapping: dict[str, bool]


def _blank_brace_bodies(source: str, keyword: str) -> str:
    """Replace struct/enum bodies with spaces so field names are not variables."""
    chars = list(source)
    for match in re.finditer(rf"\b{keyword}\s+[A-Za-z_]\w*", source):
        index = _skip_ws(source, match.end())
        if index >= len(source) or source[index] != "{":
            continue
        end = _skip_balanced(source, index)
        if end is None:
            continue
        for pos in range(index, end):
            if chars[pos] != "\n":
                chars[pos] = " "
    return "".join(chars)


def _parse_struct_fields(body: str, struct_names: set[str]) -> dict[str, tuple]:
    fields: dict[str, tuple] = {}
    for chunk in body.split(";"):
        piece = chunk.strip()
        if not piece:
            continue
        ident_matches = list(_IDENT_RE.finditer(piece))
        if len(ident_matches) < 2:
            continue
        name = ident_matches[-1].group(0)
        type_text = piece[: ident_matches[-1].start()].strip()
        for keyword in _TYPE_KEYWORDS:
            type_text = re.sub(rf"\b{keyword}\b", " ", type_text)
        parsed = _parse_sol_type(type_text, struct_names)
        if parsed is not None:
            fields[name] = parsed
    return fields


def _collect_structs(source: str) -> dict[str, dict[str, tuple]]:
    names: list[str] = []
    bodies: dict[str, str] = {}
    for match in _STRUCT_DEF_RE.finditer(source):
        index = _skip_ws(source, match.end())
        if index >= len(source) or source[index] != "{":
            continue
        end = _skip_balanced(source, index)
        if end is None:
            continue
        name = match.group("name")
        names.append(name)
        bodies[name] = source[index + 1 : end - 1]
    name_set = set(names)
    return {name: _parse_struct_fields(bodies[name], name_set) for name in names}


def _struct_has_nested_mapping(
    name: str, structs: dict[str, dict[str, tuple]], memo: dict[str, bool], stack: set[str]
) -> bool:
    if name in memo:
        return memo[name]
    if name in stack:
        return False
    stack.add(name)
    found = False
    for field_type in structs.get(name, {}).values():
        if _type_contains_mapping(field_type, structs, memo, stack):
            found = True
            break
    stack.remove(name)
    memo[name] = found
    return found


def _type_contains_mapping(
    typ: tuple,
    structs: dict[str, dict[str, tuple]],
    memo: dict[str, bool],
    stack: set[str],
) -> bool:
    kind, payload = typ
    if kind == "mapping":
        return True
    if kind == "array":
        return _type_contains_mapping(payload, structs, memo, stack)
    if kind == "struct":
        return _struct_has_nested_mapping(payload, structs, memo, stack)
    return False


def _skip_type_keywords(source: str, index: int) -> int:
    while True:
        index = _skip_ws(source, index)
        matched = False
        for keyword in _TYPE_KEYWORDS:
            end = index + len(keyword)
            if source.startswith(keyword, index) and (
                end == len(source) or not (source[end].isalnum() or source[end] == "_")
            ):
                index = end
                matched = True
                break
        if not matched:
            return index


def _decl_name_at(source: str, index: int) -> tuple[str, int] | None:
    index = _skip_type_keywords(source, index)
    match = _IDENT_RE.match(source, index)
    if match is None:
        return None
    end = match.end()
    nxt = _skip_ws(source, end)
    if nxt < len(source) and source[nxt] not in ";=, )":
        return None
    return match.group(0), end


def _previous_word(source: str, index: int) -> str:
    match = _WORD_BEFORE_RE.search(source, 0, index)
    return match.group(1) if match else ""


def _preceded_by_arrow(source: str, index: int) -> bool:
    pos = index
    while pos > 0 and source[pos - 1] in " \t\r\n":
        pos -= 1
    return pos >= 2 and source[pos - 2 : pos] == "=>"


def _collect_mapping_variables(source: str, struct_names: set[str]) -> dict[str, tuple]:
    variables: dict[str, tuple] = {}
    for match in _MAPPING_RE.finditer(source):
        after = _skip_ws(source, match.end())
        if after >= len(source) or source[after] != "(":
            continue
        close = _skip_balanced(source, after)
        if close is None:
            continue
        parsed = _parse_sol_type(source[match.start() : close], struct_names)
        if parsed is None:
            continue
        decl = _decl_name_at(source, close)
        if decl is None:
            continue
        variables[decl[0]] = parsed
    return variables


def _collect_named_type_variables(
    source: str, struct_names: set[str], skip: set[str]
) -> dict[str, tuple]:
    variables: dict[str, tuple] = {}
    if not struct_names:
        return variables
    names = "|".join(sorted(struct_names, key=len, reverse=True))
    pattern = re.compile(rf"\b(?P<type>{names})\b")
    for match in pattern.finditer(source):
        if match.group("type") in skip:
            continue
        if _preceded_by_arrow(source, match.start()):
            continue
        if _previous_word(source, match.start()) in _TYPE_DECL_LEAD:
            continue
        index = match.end()
        arrays = 0
        while True:
            index = _skip_ws(source, index)
            if index < len(source) and source[index] == "[":
                close = _skip_balanced(source, index)
                if close is None:
                    break
                arrays += 1
                index = close
                continue
            break
        decl = _decl_name_at(source, index)
        if decl is None or decl[0] in struct_names:
            continue
        parsed: tuple = ("struct", match.group("type"))
        for _ in range(arrays):
            parsed = ("array", parsed)
        variables[decl[0]] = parsed
    return variables


def _build_delete_types(lines: list[str]) -> _DeleteTypes:
    source = "\n".join(_code_only_lines(lines))
    structs = _collect_structs(source)
    struct_names = set(structs)
    stripped = _blank_brace_bodies(_blank_brace_bodies(source, "struct"), "enum")
    variables = _collect_mapping_variables(stripped, struct_names)
    skip = set(variables)
    variables.update(_collect_named_type_variables(stripped, struct_names, skip))
    memo: dict[str, bool] = {}
    nested = {
        name: _struct_has_nested_mapping(name, structs, memo, set()) for name in structs
    }
    return _DeleteTypes(structs=structs, variables=variables, has_nested_mapping=nested)


def _count_indexers(source: str, index: int) -> tuple[int, int]:
    count = 0
    while True:
        index = _skip_ws(source, index)
        if index >= len(source) or source[index] != "[":
            return count, index
        close = _skip_balanced(source, index)
        if close is None:
            return count, index
        count += 1
        index = close


def _iter_delete_targets(source: str) -> Iterator[_DeleteTarget]:
    for match in _DELETE_RE.finditer(source):
        index = _skip_ws(source, match.end())
        ident = _IDENT_RE.match(source, index)
        if ident is None:
            continue
        root = ident.group(0)
        index = ident.end()
        root_indexes, index = _count_indexers(source, index)
        fields: list[tuple[str, int]] = []
        while True:
            nxt = _skip_ws(source, index)
            if nxt >= len(source) or source[nxt] != ".":
                break
            nxt = _skip_ws(source, nxt + 1)
            field = _IDENT_RE.match(source, nxt)
            if field is None:
                break
            index = field.end()
            n_idx, index = _count_indexers(source, index)
            fields.append((field.group(0), n_idx))
        yield _DeleteTarget(
            line_number=source.count("\n", 0, match.start()) + 1,
            root=root,
            root_indexes=root_indexes,
            fields=tuple(fields),
        )


def _deleted_type(target: _DeleteTarget, types: _DeleteTypes) -> tuple | None:
    current = types.variables.get(target.root)
    if current is None:
        return None
    current = _peel_indexes(current, target.root_indexes)
    if current is None:
        return None
    for field_name, n_idx in target.fields:
        if current[0] != "struct":
            return None
        field_type = types.structs.get(current[1], {}).get(field_name)
        if field_type is None:
            return None
        current = _peel_indexes(field_type, n_idx)
        if current is None:
            return None
    return current


def _detect_delete_whole_mapping(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # `delete mappingVar` does not wipe keys. The same is true of a mapping
    # field (`delete account.operators`) and of an inner mapping left after
    # peeling some keys (`delete nested[user]` when the value is a mapping).
    types = _build_delete_types(lines)
    if not types.variables:
        return
    source = "\n".join(_code_only_lines(lines))
    message = (
        "delete on a mapping has no effect; the keys and values stay. "
        "Delete each key, or bump a nonce / epoch instead of wiping the map."
    )
    reported: set[int] = set()
    for target in _iter_delete_targets(source):
        if ignore_next_lines and target.line_number in ignore_next_lines:
            continue
        if target.line_number in reported:
            continue
        deleted = _deleted_type(target, types)
        if deleted is None or deleted[0] != "mapping":
            continue
        reported.add(target.line_number)
        yield Finding(
            file_path=file_path,
            line_number=target.line_number,
            code="A055",
            severity="MEDIUM",
            message=message,
            line_text=lines[target.line_number - 1].rstrip(),
        )


def _detect_delete_struct_with_mapping(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # `delete account` / `delete accounts[user]` zeroes uint and address
    # members, but mapping members are skipped, so leftover approvals or
    # balances stay reachable under the same key.
    types = _build_delete_types(lines)
    if not types.variables:
        return
    source = "\n".join(_code_only_lines(lines))
    message = (
        "delete of a struct does not clear mapping members; leftover keys stay. "
        "Delete each nested mapping key, or keep that data in a separate mapping."
    )
    reported: set[int] = set()
    for target in _iter_delete_targets(source):
        if ignore_next_lines and target.line_number in ignore_next_lines:
            continue
        if target.line_number in reported:
            continue
        deleted = _deleted_type(target, types)
        if deleted is None or deleted[0] != "struct":
            continue
        if not types.has_nested_mapping.get(deleted[1]):
            continue
        reported.add(target.line_number)
        yield Finding(
            file_path=file_path,
            line_number=target.line_number,
            code="A056",
            severity="MEDIUM",
            message=message,
            line_text=lines[target.line_number - 1].rstrip(),
        )



# --- A057: ERC-4626 first deposit mints shares 1:1 when totalSupply() is 0 ---

_SUPPLY_WORD = r"(?:total_?[sS]upply\s*\(\s*\)|_?totalSupply|_?supply)"
_SUPPLY_ALIAS_RE = re.compile(
    r"\b(?:uint\d*\s+)?(?P<name>[A-Za-z_]\w*)\s*=\s*(?:total_?[sS]upply|_totalSupply)\s*\(\s*\)"
)
_ZERO_LIT = r"(?:0|uint\d*\s*\(\s*0\s*\))"
_VAULT_HINT_RE = re.compile(r"share|asset|vault|deposit", re.IGNORECASE)
_DEAD_SHARES_RE = re.compile(
    r"_?mint\s*\(\s*(?:address\s*\(\s*(?:0|0x0+)\s*\)|0x0+\b|address\s*\(\s*0x0*dead\s*\)|DEAD\b|dead\b)"
)
_BARE_NAME_RE = re.compile(r"\s*\(?\s*(?P<rhs>[A-Za-z_]\w*)\s*\)?\s*")
_VIRTUAL_OFFSET_RE = re.compile(r"_decimalsOffset|VIRTUAL_(?:SHARES|ASSETS|OFFSET)")
_ONE_TO_ONE_RE = re.compile(
    r"(?:\breturn\s+|\b(?P<lhs>[A-Za-z_]\w*)\s*=(?!=)\s*)"
    r"\(?\s*(?P<rhs>[A-Za-z_]\w*)\s*\)?\s*(?:[;:]|$)"
)


def _supply_conditions(body: str) -> tuple[re.Pattern[str], re.Pattern[str]]:
    words = [_SUPPLY_WORD]
    for alias in _SUPPLY_ALIAS_RE.finditer(body):
        words.append(re.escape(alias.group("name")))
    word = r"\b(?:" + "|".join(words) + ")"
    empty = re.compile(rf"(?:{word}\s*==\s*{_ZERO_LIT}|{_ZERO_LIT}\s*==\s*{word})")
    nonempty = re.compile(rf"(?:{word}\s*(?:!=|>)\s*{_ZERO_LIT}|{_ZERO_LIT}\s*(?:!=|<)\s*{word})")
    return empty, nonempty


def _match_delim(text: str, open_index: int, opener: str, closer: str) -> int | None:
    depth = 0
    for i in range(open_index, len(text)):
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                return i
    return None


def _statement_end(text: str, index: int) -> int:
    """End of one statement starting at index: a whole block, or up to ';'."""
    index = _skip_ws(text, index)
    if index < len(text) and text[index] == "{":
        close = _match_delim(text, index, "{", "}")
        return len(text) if close is None else close + 1
    semi = text.find(";", index)
    return len(text) if semi < 0 else semi + 1


def _split_ternary(text: str, question: int) -> tuple[int, int] | None:
    """Given the index of '?', return (index of its ':', end of the false branch)."""
    depth = 0
    nested = 0
    for i in range(question + 1, len(text)):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return None
            depth -= 1
        elif depth == 0 and ch == "?":
            nested += 1
        elif depth == 0 and ch == ":":
            if nested:
                nested -= 1
                continue
            j = i + 1
            inner = 0
            while j < len(text):
                c = text[j]
                if c in "([{":
                    inner += 1
                elif c in ")]}":
                    if inner == 0:
                        break
                    inner -= 1
                elif inner == 0 and c in ";,":
                    break
                j += 1
            return i, j
        elif depth == 0 and ch == ";":
            return None
    return None


def _first_deposit_branches(body: str) -> Iterator[tuple[int, str]]:
    """Yield (offset, text) for code that only runs while the share supply is 0."""
    empty, nonempty = _supply_conditions(body)

    for match in re.finditer(r"\bif\s*(?=\()", body):
        open_paren = body.find("(", match.start())
        close_paren = _match_delim(body, open_paren, "(", ")")
        if close_paren is None:
            continue
        cond = body[open_paren + 1 : close_paren]
        then_start = _skip_ws(body, close_paren + 1)
        then_end = _statement_end(body, then_start)
        if empty.search(cond):
            yield then_start, body[then_start:then_end]
        elif nonempty.search(cond):
            else_match = re.compile(r"\s*else\b").match(body, then_end)
            if else_match is None:
                continue
            else_start = _skip_ws(body, else_match.end())
            if re.compile(r"if\b").match(body, else_start):
                continue
            yield else_start, body[else_start : _statement_end(body, else_start)]

    for match in re.finditer(r"\?", body):
        split = _split_ternary(body, match.start())
        if split is None:
            continue
        colon, end = split
        stmt_start = max(body.rfind(c, 0, match.start()) for c in ";{}") + 1
        cond = body[stmt_start : match.start()]
        if empty.search(cond):
            yield match.end(), body[match.end() : colon]
        elif nonempty.search(cond):
            yield colon + 1, body[colon + 1 : end]


def _param_names(header: str) -> set[str]:
    open_paren = header.find("(")
    if open_paren < 0:
        return set()
    close = _match_delim(header, open_paren, "(", ")")
    if close is None:
        return set()
    names: set[str] = set()
    for part in _split_top_level_args(header[open_paren + 1 : close]):
        part = part.split("=", 1)[0]
        tokens = re.findall(r"[A-Za-z_]\w*", part)
        if len(tokens) >= 2:
            names.add(tokens[-1])
    return names


def _detect_first_deposit_one_to_one(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A vault that prices the first deposit 1:1 (supply == 0 gives shares ==
    # assets) lets an attacker donate assets to inflate the share price, so
    # the next depositor's shares round down, possibly to zero. Virtual
    # shares / assets or dead shares locked on the first deposit stop it.
    clean = _code_only_lines(lines)
    message = (
        "first deposit mints shares 1:1 when totalSupply() is 0, which opens "
        "the ERC-4626 inflation attack. Add a virtual shares/assets offset, or "
        "lock some dead shares on the first deposit."
    )
    reported: set[int] = set()
    for func in _iter_functions(clean):
        body = "\n".join(clean[func.start_line - 1 : func.end_line])
        params = _param_names(func.header)
        if not params or "supply" not in body.lower():
            continue
        for offset, branch in _first_deposit_branches(body):
            if _DEAD_SHARES_RE.search(branch) or _VIRTUAL_OFFSET_RE.search(branch):
                continue
            matches = list(_ONE_TO_ONE_RE.finditer(branch))
            bare = _BARE_NAME_RE.fullmatch(branch)
            if bare is not None and not matches:
                matches = [bare]
            for m in matches:
                lhs = None if m is bare else m.group("lhs")
                rhs = m.group("rhs")
                if rhs not in params:
                    continue
                if lhs is None:
                    hint = branch + " " + func.name + " " + func.header
                else:
                    hint = branch + " " + func.name + " " + lhs
                if not _VAULT_HINT_RE.search(hint):
                    continue
                start = offset + m.start("rhs")
                line_no = func.start_line + body[:start].count("\n")
                if ignore_next_lines and line_no in ignore_next_lines:
                    break
                if line_no not in reported:
                    reported.add(line_no)
                    yield Finding(
                        file_path=file_path,
                        line_number=line_no,
                        code="A057",
                        severity="HIGH",
                        message=message,
                        line_text=lines[line_no - 1].rstrip(),
                    )
                break


AUTHORIZE_UPGRADE_NAMES = frozenset({"_authorizeupgrade", "authorizeupgrade"})
AUTHORIZE_UPGRADE_MESSAGE = (
    "_authorizeUpgrade() has no caller check, so anyone can replace the "
    "implementation behind a UUPS proxy. Gate it with onlyOwner, onlyRole, "
    "or a msg.sender check."
)


def _detect_unguarded_authorize_upgrade(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # OpenZeppelin UUPS calls _authorizeUpgrade from a public upgradeTo.
    # An empty override, or one with no onlyOwner / onlyRole / msg.sender
    # check, lets anyone point the proxy at hostile code.
    clean = _code_only_lines(lines)
    for func in _iter_functions(lines):
        if func.name.lower() not in AUTHORIZE_UPGRADE_NAMES:
            continue
        if ignore_next_lines and func.start_line in ignore_next_lines:
            continue
        source = "\n".join(clean[func.start_line - 1 : func.end_line])
        header, _, body = source.partition("{")
        if ACCESS_MODIFIER_PATTERN.search(header):
            continue
        if _has_auth_check(body) or SENDER_GUARD_PATTERN.search(body):
            continue
        yield Finding(
            file_path=file_path,
            line_number=func.start_line,
            code="A058",
            severity="HIGH",
            message=AUTHORIZE_UPGRADE_MESSAGE,
            line_text=lines[func.start_line - 1].rstrip(),
        )


TRY_KEYWORD = re.compile(r"\btry\b")
CATCH_KEYWORD = re.compile(r"\bcatch\b")
CATCH_IDENT = re.compile(r"[A-Za-z_]\w*")
# `{value: ...}` / `{gas: ...}` / `{salt: ...}` sit on the call, not the try body.
CALL_OPTIONS_HEAD = re.compile(r"\{\s*[A-Za-z_]\w*\s*:")
# Solidity try/catch only wraps an external call or a `new` creation.
TRY_EXTERNAL = re.compile(r"\bnew\b|\.\s*[A-Za-z_]\w*\s*(?:\{|\()")
EMPTY_CATCH_MESSAGE = (
    "empty catch swallows a revert from an external call, so the caller never "
    "learns it failed. Handle the error or let it bubble."
)


def _skip_ws(text: str, index: int) -> int:
    n = len(text)
    while index < n and text[index] in " \t\r\n":
        index += 1
    return index


def _block_end(text: str, open_index: int) -> int | None:
    """Index just after the matching ``}`` for the ``{`` at ``open_index``."""
    body = _extract_brace_body(text, open_index)
    if body is None:
        return None
    return open_index + 1 + len(body) + 1


def _success_body_open(text: str, try_end: int) -> int | None:
    """Index of the ``{`` that opens the try success body."""
    index = try_end
    n = len(text)
    paren = 0
    while index < n:
        char = text[index]
        if char == "(":
            paren += 1
            index += 1
            continue
        if char == ")":
            paren = max(paren - 1, 0)
            index += 1
            continue
        if char == "{" and paren == 0:
            if CALL_OPTIONS_HEAD.match(text, index):
                end = _block_end(text, index)
                if end is None:
                    return None
                index = end
                continue
            return index
        index += 1
    return None


def _parse_catch_clauses(text: str, after_success: int) -> list[tuple[int, str]]:
    """``(offset of catch, body text)`` for each clause after a try body."""
    clauses: list[tuple[int, str]] = []
    index = _skip_ws(text, after_success)
    n = len(text)
    while True:
        match = CATCH_KEYWORD.match(text, index)
        if match is None:
            break
        catch_at = match.start()
        index = _skip_ws(text, match.end())
        if index < n and text[index] == "(":
            close = _close_paren_end(text, index)
            if close is None:
                break
            index = _skip_ws(text, close)
        else:
            ident = CATCH_IDENT.match(text, index)
            if ident is not None:
                after_ident = _skip_ws(text, ident.end())
                if after_ident < n and text[after_ident] == "(":
                    close = _close_paren_end(text, after_ident)
                    if close is None:
                        break
                    index = _skip_ws(text, close)
        if index >= n or text[index] != "{":
            break
        body = _extract_brace_body(text, index)
        if body is None:
            break
        clauses.append((catch_at, body))
        index = _skip_ws(text, index + 1 + len(body) + 1)
    return clauses


def _detect_empty_catch(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Solidity try/catch only wraps an external call or contract creation.
    # An empty catch (including comment-only) hides the revert, so the rest of
    # the function runs as if the call succeeded.
    code_lines = _code_only_lines(lines)
    source = "\n".join(code_lines)
    assembly = _assembly_lines(code_lines)
    for match in TRY_KEYWORD.finditer(source):
        open_index = _success_body_open(source, match.end())
        if open_index is None:
            continue
        if not TRY_EXTERNAL.search(source[match.end() : open_index]):
            continue
        success_end = _block_end(source, open_index)
        if success_end is None:
            continue
        for catch_at, body in _parse_catch_clauses(source, success_end):
            if body.strip():
                continue
            line_no = source[:catch_at].count("\n") + 1
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            if line_no in assembly:
                continue
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A059",
                severity="MEDIUM",
                message=EMPTY_CATCH_MESSAGE,
                line_text=lines[line_no - 1].rstrip(),
            )


# High-level CREATE2: new Foo{salt: EXPR} or new Foo{value: v, salt: EXPR}.
NEW_WITH_OPTIONS = re.compile(
    r"\bnew\b\s+(?:[A-Za-z_]\w*\s*\.\s*)*[A-Za-z_]\w*\s*\{"
)
# Yul / inline assembly CREATE2: create2(value, offset, size, salt).
CREATE2_CALL = re.compile(r"(?<![\w.])create2\s*\(")
# OpenZeppelin Create2.deploy(amount, salt, bytecode[, deployer]).
CREATE2_LIB_DEPLOY = re.compile(r"\bCreate2\s*\.\s*deploy\s*\(")
# address(this), msg.sender, block.timestamp, or a bare identifier.
SALT_TOKEN = re.compile(
    r"address\s*\(\s*this\s*\)"
    r"|(?:msg|tx|block)\s*\.\s*[A-Za-z_]\w*"
    r"|(?<![A-Za-z0-9_])[A-Za-z_]\w*"
)
SALT_ASSIGN = re.compile(
    r"(?:(?:bytes32|bytes(?:\s+(?:memory|calldata|storage))?|u?int(?:\d+)?)\s+)?"
    r"(?P<name>[A-Za-z_]\w*)\s*=(?!=)\s*(?P<expr>[^;]+);"
)
FILE_SALT_CONST = re.compile(
    r"\b(?:bytes32|bytes|u?int(?:\d+)?)\s+(?:(?:public|private|internal)\s+)*"
    r"(?:constant|immutable)\s+(?P<name>[A-Za-z_]\w*)\s*=\s*(?P<expr>[^;]+);",
    re.IGNORECASE,
)
# Public tx / block fields. Hashing only these is still front-runnable.
WEAK_SALT_TOKENS = frozenset(
    {
        "msg.sender",
        "tx.origin",
        "block.timestamp",
        "block.number",
        "now",
        "address(this)",
        "caller",
        "origin",
        "timestamp",
        "number",
    }
)
# Casts, hashes, ABI encoders, and other public env fields that add no uniqueness.
SALT_WRAPPER_TOKENS = frozenset(
    {
        "keccak256",
        "sha256",
        "ripemd160",
        "abi",
        "encode",
        "encodepacked",
        "encodewithselector",
        "encodewithsignature",
        "encodecall",
        "bytes32",
        "bytes",
        "uint256",
        "uint160",
        "uint",
        "int256",
        "int",
        "address",
        "this",
        "packed",
        "hex",
        "true",
        "false",
        "block.chainid",
        "chainid",
        "block.coinbase",
        "coinbase",
        "block.basefee",
        "basefee",
        "block.gaslimit",
        "gaslimit",
        "msg.value",
        "msg.data",
        "msg.sig",
        "callvalue",
        "calldataload",
        "calldatasize",
        "gas",
        "gasleft",
        "add",
        "sub",
        "mul",
        "div",
        "mod",
        "and",
        "or",
        "xor",
        "not",
        "shl",
        "shr",
        "byte",
        "mload",
        "mstore",
    }
)
PREDICTABLE_CREATE2_SALT_MESSAGE = (
    "create2 salt is derived only from msg.sender / block.timestamp / "
    "block.number, so a frontrunner can deploy to the same address. Mix in a "
    "caller-chosen nonce or a stored counter."
)
CONSTANT_CREATE2_SALT_MESSAGE = (
    "create2 salt is a constant, so the address is known before the "
    "transaction lands and a frontrunner can take it. Use a caller-chosen "
    "nonce or a stored counter."
)
SALT_NUMBER = re.compile(r"\b0x[0-9a-fA-F_]+\b|\b\d[\d_]*\b")


def _option_value(options: str, key: str) -> str | None:
    """Value of ``key:`` in a ``{salt: x, value: y}`` options object."""
    for part in _split_top_level_args(options):
        if ":" not in part:
            continue
        name, value = part.split(":", 1)
        if name.strip() == key:
            return value.strip()
    return None


def _iter_create2_salts(source: str) -> Iterator[tuple[int, str]]:
    """``(offset, salt expression)`` for each high-level or assembly CREATE2."""
    for match in NEW_WITH_OPTIONS.finditer(source):
        open_index = match.end() - 1
        body = _extract_brace_body(source, open_index)
        if body is None:
            continue
        salt = _option_value(body, "salt")
        if salt:
            yield match.start(), salt
    for match in CREATE2_CALL.finditer(source):
        args = _extract_paren_args(source, match.end() - 1)
        if args is None:
            continue
        parts = _split_top_level_args(args)
        if len(parts) >= 4:
            yield match.start(), parts[3]
    for match in CREATE2_LIB_DEPLOY.finditer(source):
        args = _extract_paren_args(source, match.end() - 1)
        if args is None:
            continue
        parts = _split_top_level_args(args)
        if len(parts) >= 2:
            yield match.start(), parts[1]


def _salt_tokens(expr: str) -> list[str]:
    """Identifiers in a salt expression, with ``msg.sender`` kept as one token."""
    tokens: list[str] = []
    for match in SALT_TOKEN.finditer(expr):
        tokens.append(re.sub(r"\s+", "", match.group(0)))
    return tokens


def _file_salt_constants(source: str) -> dict[str, str]:
    """``bytes32 constant NAME = expr`` (and immutable) bindings in the file."""
    env: dict[str, str] = {}
    for match in FILE_SALT_CONST.finditer(source):
        env[match.group("name")] = match.group("expr").strip()
    return env


def _local_salt_assigns(body: str) -> dict[str, str]:
    """Simple ``name = expr;`` bindings in a function body, last write wins."""
    env: dict[str, str] = {}
    for match in SALT_ASSIGN.finditer(body):
        name = match.group("name")
        # Skip ``==`` leftovers and comparisons that slipped through.
        before = body[max(0, match.start("name") - 1) : match.start("name")]
        if before in ("=", "!", "<", ">", "+", "-", "*", "/", "&", "|", "^"):
            continue
        env[name] = match.group("expr").strip()
    return env


def _resolve_salt_expr(expr: str, env: dict[str, str], skip: set[str]) -> str:
    """Inline local / constant names in ``expr`` a few times."""
    result = expr
    for _ in range(8):
        changed = False
        for name, value in env.items():
            if name in skip:
                continue
            pattern = re.compile(rf"\b{re.escape(name)}\b")
            if pattern.search(result) is None:
                continue
            result = pattern.sub(f"({value})", result)
            changed = True
        if not changed:
            break
    return result


def _is_weak_create2_salt(expr: str) -> bool:
    """True when every identifier is a public tx/block field or a hash/cast wrapper."""
    tokens = _salt_tokens(expr)
    if not tokens:
        return False
    saw_weak = False
    for token in tokens:
        folded = token.lower()
        if token in WEAK_SALT_TOKENS or folded in WEAK_SALT_TOKENS:
            saw_weak = True
            continue
        if folded in SALT_WRAPPER_TOKENS:
            continue
        return False
    return saw_weak


def _is_constant_create2_salt(expr: str) -> bool:
    """True when the salt is a numeric / hex literal (optionally wrapped in casts)."""
    if _is_weak_create2_salt(expr):
        return False
    for token in _salt_tokens(expr):
        folded = token.lower()
        if token in WEAK_SALT_TOKENS or folded in WEAK_SALT_TOKENS:
            return False
        if folded in SALT_WRAPPER_TOKENS:
            continue
        return False
    return SALT_NUMBER.search(expr) is not None


def _detect_predictable_create2_salt(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # CREATE2 addresses are keccak(0xff ++ deployer ++ salt ++ initcode).
    # A salt built only from msg.sender, the block time, or the block number
    # is public before the tx lands, so anyone can deploy to the same address.
    # Hashing those fields together does not help. A caller-chosen nonce or a
    # stored counter does.
    code_lines = _code_only_lines(lines)
    source = "\n".join(code_lines)
    assembly = _assembly_lines(code_lines)
    funcs = list(_iter_functions(lines, include_constructors=True))
    reported: set[int] = set()
    for offset, salt in _iter_create2_salts(source):
        line_no = source[:offset].count("\n") + 1
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        if line_no in reported:
            continue
        if CREATE2_CALL.match(source, offset) is not None and line_no not in assembly:
            continue
        env, skip = _create2_salt_env(source, code_lines, funcs, line_no)
        resolved = _resolve_salt_expr(salt, env, skip)
        if not _is_weak_create2_salt(resolved):
            continue
        reported.add(line_no)
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A060",
            severity="HIGH",
            message=PREDICTABLE_CREATE2_SALT_MESSAGE,
            line_text=lines[line_no - 1].rstrip(),
        )


def _create2_salt_env(
    source: str,
    code_lines: list[str],
    funcs: list[_FunctionInfo],
    line_no: int,
) -> tuple[dict[str, str], set[str]]:
    """Local assignments plus file-level constants, and names not to rewrite."""
    env = _file_salt_constants(source)
    skip: set[str] = set()
    for func in funcs:
        if func.start_line <= line_no <= func.end_line:
            body = "\n".join(code_lines[func.start_line - 1 : func.end_line])
            skip = _param_names(func.header)
            env.update(_local_salt_assigns(body))
            break
    return env, skip


def _detect_constant_create2_salt(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A salt of 0, bytes32(0), a hex literal, or a named constant is known
    # at compile time. Anyone can compute the CREATE2 address and deploy
    # there first. A caller-chosen nonce or a stored counter stays quiet.
    code_lines = _code_only_lines(lines)
    source = "\n".join(code_lines)
    assembly = _assembly_lines(code_lines)
    funcs = list(_iter_functions(lines, include_constructors=True))
    reported: set[int] = set()
    for offset, salt in _iter_create2_salts(source):
        line_no = source[:offset].count("\n") + 1
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        if line_no in reported:
            continue
        if CREATE2_CALL.match(source, offset) is not None and line_no not in assembly:
            continue
        env, skip = _create2_salt_env(source, code_lines, funcs, line_no)
        resolved = _resolve_salt_expr(salt, env, skip)
        if not _is_constant_create2_salt(resolved):
            continue
        reported.add(line_no)
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A061",
            severity="HIGH",
            message=CONSTANT_CREATE2_SALT_MESSAGE,
            line_text=lines[line_no - 1].rstrip(),
        )


# --- A062: EIP-712 DOMAIN_SEPARATOR cached as immutable / constant ---
SEPARATOR_NAME_RE = r"_*(?:(?:cached|eip712)_)?domain_?separator(?:_?v\d+)?"
BYTES32_SEPARATOR_DECL = re.compile(
    rf"(?i)\bbytes32\b(?P<qual>(?:\s+(?:public|private|internal|constant|"
    rf"immutable|override|transient|virtual))*)\s+(?P<name>{SEPARATOR_NAME_RE})\b"
)
SEPARATOR_ASSIGN = re.compile(rf"(?i)\b(?P<name>{SEPARATOR_NAME_RE})\s*=(?!=)")
# Rebuild-on-fork compares chainid to a stored id, not to a literal.
CHAINID_VS_NAME = re.compile(
    r"(?i)(?:block\s*\.\s*chainid|chainid\s*\(\s*\))\s*(?:==|!=)\s*[A-Za-z_]\w*"
    r"|[A-Za-z_]\w*\s*(?:==|!=)\s*(?:block\s*\.\s*chainid|chainid\s*\(\s*\))"
)
CACHED_DOMAIN_SEPARATOR_MESSAGE = (
    "EIP-712 DOMAIN_SEPARATOR is cached as immutable/constant, so a fork "
    "keeps the old chain id and signatures still verify. Rebuild it when "
    "block.chainid changes, or hash it on every call."
)


def _func_at_line(funcs: Sequence[_FunctionInfo], line_no: int) -> _FunctionInfo | None:
    """Function whose body covers ``line_no``, if any."""
    for func in funcs:
        if func.start_line <= line_no <= func.end_line:
            return func
    return None


def _detect_cached_domain_separator(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Baking chainid into a domain separator at deploy time (immutable,
    # constant, or assigned in a constructor / initialize) leaves it valid
    # after a fork, so old-chain signatures still verify. Hashing it on
    # every call, or rebuilding when block.chainid != cachedChainId, is fine.
    code_lines = _code_only_lines(lines)
    source = "\n".join(code_lines)
    if CHAINID_VS_NAME.search(source):
        return
    assembly = _assembly_lines(code_lines)
    funcs = list(_iter_functions(lines, include_constructors=True))
    func_lines: set[int] = set()
    for func in funcs:
        func_lines.update(range(func.start_line, func.end_line + 1))
    state_names: set[str] = set()
    flagged_names: set[str] = set()
    reported: set[int] = set()

    for match in BYTES32_SEPARATOR_DECL.finditer(source):
        line_no = source[: match.start()].count("\n") + 1
        if line_no in func_lines or line_no in assembly:
            continue
        name = match.group("name")
        state_names.add(name.lower())
        qual = match.group("qual").lower()
        initialized = source[match.end() :].lstrip().startswith("=")
        cached = "constant" in qual or "immutable" in qual or initialized
        if not cached:
            continue
        flagged_names.add(name.lower())
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        if line_no in reported:
            continue
        reported.add(line_no)
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A062",
            severity="HIGH",
            message=CACHED_DOMAIN_SEPARATOR_MESSAGE,
            line_text=lines[line_no - 1].rstrip(),
        )

    for match in SEPARATOR_ASSIGN.finditer(source):
        line_no = source[: match.start()].count("\n") + 1
        if line_no in reported or line_no in assembly:
            continue
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        name = match.group("name")
        folded = name.lower()
        if folded in flagged_names or folded not in state_names:
            continue
        func = _func_at_line(funcs, line_no)
        if func is None or func.is_view_or_pure:
            continue
        reported.add(line_no)
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A062",
            severity="HIGH",
            message=CACHED_DOMAIN_SEPARATOR_MESSAGE,
            line_text=lines[line_no - 1].rstrip(),
        )


# --- A063: EIP-712 domain typehash / hash missing chainId or verifyingContract ---
KECCAK256_CALL = re.compile(r"\bkeccak256\s*\(")
ABI_ENCODE_HEAD = re.compile(r"\s*abi\s*\.\s*encode(?:packed)?\s*\(", re.IGNORECASE)
STRING_LIT = re.compile(r'(?P<q>["\'])(?P<body>(?:\\.|[^\\])*?)(?P=q)')
DOMAIN_TYPEHASH_IDENT = re.compile(r"(?i)\b_*(?:eip712_?)?(?:domain_?)?typehash\b")
CHAINID_ARG = re.compile(
    r"block\s*\.\s*chainid|\bchainid\s*\(\s*\)|\bchain_?id\b",
    re.IGNORECASE,
)
VERIFYING_ARG = re.compile(
    r"address\s*\(\s*this\s*\)"
    r"|address\s*\(\s*\)"
    r"|\b_?verifyingContract\b",
    re.IGNORECASE,
)
SEPARATOR_BEFORE = re.compile(rf"(?i)\b{SEPARATOR_NAME_RE}\s*=\s*$")
EIP712_TYPE_MESSAGE = (
    "EIP-712 domain typehash is missing {fields}, so signatures can be "
    "replayed on another chain or contract. Include chainId and "
    "verifyingContract and pass block.chainid and address(this) when hashing."
)
EIP712_ENCODE_MESSAGE = (
    "EIP-712 domain hash omits {fields} in abi.encode, so signatures can "
    "be replayed on another chain or contract. Pass block.chainid and "
    "address(this) when hashing the domain."
)


def _inside_string(source: str, index: int) -> bool:
    """True if ``index`` sits inside a string literal in ``source``."""
    i = 0
    quote = ""
    while i < index:
        char = source[i]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
            i += 1
            continue
        if char in {'"', "'"}:
            quote = char
        i += 1
    return bool(quote)


def _concatenated_strings(text: str) -> str:
    """Join adjacent Solidity string literals in ``text``."""
    return "".join(match.group("body") for match in STRING_LIT.finditer(text))


def _eip712_type_missing(body: str) -> list[str]:
    """Fields absent from an ``EIP712Domain(...)`` type string."""
    folded = re.sub(r"\s+", "", body).lower()
    if "eip712domain" not in folded:
        return []
    missing: list[str] = []
    if "chainid" not in folded:
        missing.append("chainId")
    if "verifyingcontract" not in folded:
        missing.append("verifyingContract")
    return missing


def _eip712_encode_missing(args: str) -> list[str]:
    """Values absent from an ``abi.encode`` of a domain separator."""
    # Type strings mention chainId / verifyingContract; those are names, not values.
    code = STRING_LIT.sub(lambda match: match.group("q") + match.group("q"), args)
    missing: list[str] = []
    if CHAINID_ARG.search(code) is None:
        missing.append("chainId")
    if VERIFYING_ARG.search(code) is None:
        missing.append("verifyingContract")
    return missing


def _abi_encode_args(inner: str) -> str | None:
    """Argument text of ``abi.encode(...)`` / ``abi.encodePacked(...)`` in a keccak."""
    match = ABI_ENCODE_HEAD.match(inner)
    if match is None:
        return None
    return _extract_paren_args(inner, match.end() - 1)


def _join_missing_fields(fields: list[str]) -> str:
    if len(fields) == 1:
        return fields[0]
    return " and ".join(fields)


def _detect_eip712_domain_fields(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # An EIP-712 domain must bind the signature to this chain and this
    # contract. A typehash without chainId / verifyingContract, or an
    # abi.encode of the domain that never passes block.chainid / address(this),
    # can be replayed after a fork or at another deployment.
    code_lines = _lines_without_comments(lines)
    source = "\n".join(code_lines)
    assembly = _assembly_lines(_code_only_lines(lines))
    reported: set[int] = set()
    for match in KECCAK256_CALL.finditer(source):
        if _inside_string(source, match.start()):
            continue
        open_index = match.end() - 1
        inner = _extract_paren_args(source, open_index)
        if inner is None:
            continue
        line_no = source[: match.start()].count("\n") + 1
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        if line_no in reported or line_no in assembly:
            continue
        type_body = _concatenated_strings(inner)
        type_missing = _eip712_type_missing(type_body)
        if type_missing:
            reported.add(line_no)
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A063",
                severity="HIGH",
                message=EIP712_TYPE_MESSAGE.format(fields=_join_missing_fields(type_missing)),
                line_text=lines[line_no - 1].rstrip(),
            )
            continue
        encode_args = _abi_encode_args(inner)
        if encode_args is None:
            continue
        left = re.sub(r"\s+", " ", source[: match.start()])
        assigned = SEPARATOR_BEFORE.search(left[-120:]) is not None
        hashes_typehash = DOMAIN_TYPEHASH_IDENT.search(encode_args) is not None
        if not assigned and not hashes_typehash:
            continue
        encode_missing = _eip712_encode_missing(encode_args)
        if not encode_missing:
            continue
        reported.add(line_no)
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A063",
            severity="HIGH",
            message=EIP712_ENCODE_MESSAGE.format(fields=_join_missing_fields(encode_missing)),
            line_text=lines[line_no - 1].rstrip(),
        )


# --- A064: EIP-712 typed-data hash missing the \x19\x01 prefix ---
SEPARATOR_IN_ARGS = re.compile(rf"(?i)\b{SEPARATOR_NAME_RE}\b")
EIP712_PREFIX = re.compile(
    r"(?i)\\x19\\x01"
    r"|hex[\"']0*1901[\"']"
    r"|bytes2\s*\(\s*0x0*1901\s*\)"
    r"|uint16\s*\(\s*0x0*1901\s*\)"
    r"|\b0x0*1901\b"
    r"|\beip712_?prefix\b"
)
MISSING_EIP712_PREFIX_MESSAGE = (
    'EIP-712 typed-data hash packs the domain separator without the '
    '"\\x19\\x01" prefix, so the digest does not match EIP-712 wallets. '
    'Use keccak256(abi.encodePacked("\\x19\\x01", domainSeparator, structHash)).'
)


def _detect_missing_eip712_prefix(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # The EIP-712 digest is keccak256(abi.encodePacked("\x19\x01",
    # domainSeparator, structHash)). Packing the separator and the struct
    # hash without that prefix, or with the personal_sign prefix instead,
    # produces a different digest than wallets, so signatures will not match.
    code_lines = _lines_without_comments(lines)
    source = "\n".join(code_lines)
    assembly = _assembly_lines(_code_only_lines(lines))
    reported: set[int] = set()
    for match in KECCAK256_CALL.finditer(source):
        if _inside_string(source, match.start()):
            continue
        inner = _extract_paren_args(source, match.end() - 1)
        if inner is None:
            continue
        encode_args = _abi_encode_args(inner)
        if encode_args is None:
            continue
        # Names live in code; the prefix lives in a string or hex literal.
        code_args = STRING_LIT.sub(lambda m: m.group("q") + m.group("q"), encode_args)
        if SEPARATOR_IN_ARGS.search(code_args) is None:
            continue
        if EIP712_PREFIX.search(encode_args) is not None:
            continue
        line_no = source[: match.start()].count("\n") + 1
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        if line_no in reported or line_no in assembly:
            continue
        reported.add(line_no)
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A064",
            severity="HIGH",
            message=MISSING_EIP712_PREFIX_MESSAGE,
            line_text=lines[line_no - 1].rstrip(),
        )


# --- A065: nonce is read when recovering a signature but never incremented ---
NONCE_SLOT_RE = re.compile(r"(?i)\b_*(?:nonces?)\s*\[")
NONCE_CONSUMED_RE = re.compile(
    r"(?i)"
    r"(?:\+\+|--)(?:\s*)_*(?:nonces?)\s*\["
    r"|_*(?:nonces?)\s*\[[^\]]*\]\s*(?:\+\+|--|\+=\s*1\b)"
    r"|_*(?:nonces?)\s*\[[^\]]*\]\s*=(?!=)[^;]*\+\s*1\b"
    r"|_useNonce\s*\("
    r"|_*(?:nonces?)\s*\[[^\]]*\]\s*\.\s*increment\s*\("
    r"|_*(?:nonces?)\s*\.\s*increment\s*\("
    r"|\b(?:used|executed|consumed|claimed|spent|redeemed|invalidated)\w*"
    r"\s*\[[^\]]*\]\s*=(?!=)"
)
STALE_NONCE_MESSAGE = (
    'Signature checked in "{name}" reads a nonce but never increments it, '
    "so the same signature can be submitted again. Increment the nonce "
    "(or record used[hash] = true) after a successful recover."
)


def _detect_stale_signature_nonce(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A signed nonce that is hashed but never consumed can be replayed. The
    # usual fix is nonces[owner]++ (or _useNonce / used[hash] = true). A view
    # helper that only checks a signature is left alone; callers that bump
    # the nonce before calling a shared recover helper count as consuming it.
    contracts = [c for c in _iter_contracts(lines) if c.kind == "contract"]
    if not contracts:
        return
    functions = list(_iter_functions(lines, include_constructors=True))
    code_lines = _code_only_lines(lines)
    sources = {
        id(func): "\n".join(code_lines[func.start_line - 1 : func.end_line])
        for func in functions
    }
    reported: set[int] = set()
    for contract in contracts:
        owned = [
            func
            for func in functions
            if contract.start_line <= func.start_line <= contract.end_line
        ]
        for func in owned:
            if func.name in SIGNATURE_VERIFIER_NAMES or func.is_view_or_pure:
                continue
            source = sources[id(func)]
            match = SIGNATURE_CHECK_PATTERN.search(source)
            if not match:
                continue
            callers = [
                sources[id(other)]
                for other in owned
                if other is not func and _calls_function(sources[id(other)], func.name)
            ]
            evidence = "\n".join([source, *callers])
            if not SIGNED_DIGEST_PATTERN.search(evidence):
                continue
            if NONCE_SLOT_RE.search(evidence) is None:
                continue
            if NONCE_CONSUMED_RE.search(evidence) is not None:
                continue
            line_no = func.start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            if line_no in reported:
                continue
            reported.add(line_no)
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A065",
                severity="HIGH",
                message=STALE_NONCE_MESSAGE.format(name=func.name),
                line_text=lines[line_no - 1].rstrip(),
            )


# --- A066: flash-loan / AMM callback without checking msg.sender is the pool ---
FLASH_CALLBACK_NAMES = frozenset(
    {
        "uniswapv2call",
        "uniswapv3flashcallback",
        "uniswapv3swapcallback",
        "pancakecall",
        "pancakev3flashcallback",
        "pancakev3swapcallback",
        "onflashloan",
        "executeoperation",
        "receiveflashloan",
        "algebraflashcallback",
        "algebraswapcallback",
    }
)
CALLBACK_POOL_CHECK = re.compile(
    r"msg\.sender\s*(?:==|!=)"
    r"|(?:==|!=)\s*msg\.sender"
    r"|\bverifyCallback\s*\("
    r"|\bCallbackValidation\b",
    re.IGNORECASE,
)
UNAUTH_FLASH_CALLBACK_MESSAGE = (
    'Flash-loan callback "{name}" never checks that msg.sender is the pool, so '
    "anyone can call it and steal the borrowed funds. Require msg.sender == pair "
    "(or call verifyCallback)."
)


def _is_flash_callback(func: _FunctionInfo) -> bool:
    """True for a public/external Uniswap-style flash or swap callback."""
    if func.name.lower() not in FLASH_CALLBACK_NAMES:
        return False
    if func.is_view_or_pure:
        return False
    return func.visibility not in {"internal", "private"}


def _flash_callback_source(lines: list[str], func: _FunctionInfo) -> str:
    """Comment- and string-stripped header plus body for a callback."""
    clean = _code_only_lines(lines)
    return "\n".join(clean[func.start_line - 1 : func.end_line])


def _callback_checks_pool(source: str) -> bool:
    """True if the callback authenticates the pool / pair as msg.sender."""
    header, _, body = source.partition("{")
    if ACCESS_MODIFIER_PATTERN.search(header):
        return True
    if CALLBACK_POOL_CHECK.search(header) or CALLBACK_POOL_CHECK.search(body):
        return True
    return _has_auth_check(body)


def _detect_unauthenticated_flash_callback(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Uniswap V2/V3, Pancake, Aave, Balancer, and ERC-3156 call the borrower
    # back. If that function never checks msg.sender is the pool, anyone can
    # invoke it and drain tokens the contract thought it borrowed.
    for func in _iter_functions(lines):
        if not _is_flash_callback(func):
            continue
        if ignore_next_lines and func.start_line in ignore_next_lines:
            continue
        source = _flash_callback_source(lines, func)
        if _callback_checks_pool(source):
            continue
        yield Finding(
            file_path=file_path,
            line_number=func.start_line,
            code="A066",
            severity="HIGH",
            message=UNAUTH_FLASH_CALLBACK_MESSAGE.format(name=func.name),
            line_text=lines[func.start_line - 1].rstrip(),
        )


# --- A067: flash-loan callback does not require the initiator is this contract ---
FLASH_INITIATOR_NAMES = frozenset(
    {"sender", "initiator", "originator", "_sender", "_initiator"}
)
# Specs that always pass an initiator / original sender, even if unnamed.
CALLBACKS_WITH_INITIATOR = frozenset(
    {"uniswapv2call", "pancakecall", "onflashloan", "executeoperation"}
)
ZERO_ADDR_COMPARE_FMT = (
    r"address\s*\(\s*0(?:x0+)?\s*\)\s*(?:==|!=)\s*(?<![A-Za-z0-9_.]){name}(?![A-Za-z0-9_])"
    r"|(?<![A-Za-z0-9_.]){name}(?![A-Za-z0-9_])\s*(?:==|!=)\s*address\s*\(\s*0(?:x0+)?\s*\)"
)
BARE_NAME_COMPARE_FMT = (
    r"(?<![A-Za-z0-9_.]){name}(?![A-Za-z0-9_])\s*(?:==|!=)"
    r"|(?:==|!=)\s*(?<![A-Za-z0-9_.]){name}(?![A-Za-z0-9_])"
)
MISSING_FLASH_INITIATOR_MESSAGE = (
    'Flash-loan callback "{name}" never checks that {param} is this contract, so '
    "a third party can start the flash and hijack the callback. Require "
    "{param} == address(this)."
)


def _flash_initiator_param(header: str) -> str | None:
    """Return the `sender` / `initiator` argument name, if the callback names one."""
    for name in _param_names(header):
        if name.lower() in FLASH_INITIATOR_NAMES:
            return name
    return None


def _bare_name_has_identity_check(text: str, name: str) -> bool:
    """True if ``name`` is compared to something other than ``address(0)``.

    ``msg.sender`` must not count as a use of a parameter named ``sender``.
    """
    escaped = re.escape(name)
    stripped = re.sub(ZERO_ADDR_COMPARE_FMT.format(name=escaped), " ", text, flags=re.I)
    return bool(re.search(BARE_NAME_COMPARE_FMT.format(name=escaped), stripped))


def _detect_unchecked_flash_initiator(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # uniswapV2Call / onFlashLoan / executeOperation pass the address that
    # started the flash. If that argument is never checked, anyone can borrow
    # and have this contract's callback repay or spend on their behalf.
    # A pair check (A066) is not enough: msg.sender is the pool, not the
    # initiator. uniswapV3FlashCallback has no initiator argument and is skipped.
    for func in _iter_functions(lines):
        if not _is_flash_callback(func):
            continue
        if ignore_next_lines and func.start_line in ignore_next_lines:
            continue
        param = _flash_initiator_param(func.header)
        if param is None and func.name.lower() not in CALLBACKS_WITH_INITIATOR:
            continue
        source = _flash_callback_source(lines, func)
        if param is not None and _bare_name_has_identity_check(source, param):
            continue
        label = param if param is not None else "the initiator"
        yield Finding(
            file_path=file_path,
            line_number=func.start_line,
            code="A067",
            severity="HIGH",
            message=MISSING_FLASH_INITIATOR_MESSAGE.format(name=func.name, param=label),
            line_text=lines[func.start_line - 1].rstrip(),
        )


# --- A068: ETH sent to a caller-supplied address ---
ETH_VALUE_CALL_PATTERN = re.compile(
    r"\.\s*call\s*(?:\{[^{}]*\bvalue\s*:|\s*\.\s*value\s*\()",
    re.IGNORECASE,
)
ETH_STIPEND_SEND_PATTERN = re.compile(
    r"\.\s*(?P<method>transfer|send)\s*\(",
    re.IGNORECASE,
)
ETH_TYPE_WRAP = re.compile(
    r"^(?:payable|address)\s*\(\s*(.*)\s*\)$",
    re.IGNORECASE | re.DOTALL,
)
ETH_ALLOWLIST_FMT = r"(?<![A-Za-z0-9_])\w+\s*\[\s*{name}\s*\]"
ARBITRARY_ETH_SEND_MESSAGE = (
    'ETH is sent to "{name}", a caller-supplied address; anyone can drain this '
    "contract's balance. Send to msg.sender, or require {name} is the caller "
    "(or an allowlisted recipient)."
)


def _eth_recipient_name(receiver: str) -> str:
    """Bare identifier an ETH send targeted, after peeling ``payable`` / ``address`` wraps."""
    text = _unwrap_parens(receiver)
    for _ in range(4):
        wrapped = ETH_TYPE_WRAP.fullmatch(text)
        if not wrapped:
            break
        text = _unwrap_parens(wrapped.group(1))
    if re.fullmatch(r"[A-Za-z_]\w*", text):
        return text
    return ""


def _eth_recipient_is_bound(body: str, name: str) -> bool:
    """True if ``name`` is tied to the caller, a stored address, or an allowlist."""
    if _bare_name_has_identity_check(body, name):
        return True
    return bool(re.search(ETH_ALLOWLIST_FMT.format(name=re.escape(name)), body))


def _iter_eth_send_receivers(source: str) -> Iterator[tuple[int, str]]:
    """Yield ``(offset, receiver_text)`` for each ETH send in ``source``."""
    for match in ETH_VALUE_CALL_PATTERN.finditer(source):
        yield match.start(), source[_receiver_start(source, match.start()) : match.start()]
    for match in ETH_STIPEND_SEND_PATTERN.finditer(source):
        close_end = _close_paren_end(source, match.end() - 1)
        if close_end is None:
            continue
        args = _split_top_level_args(source[match.end() : close_end - 1])
        if len(args) != 1:
            continue
        yield match.start(), source[_receiver_start(source, match.start()) : match.start()]


def _detect_arbitrary_eth_send(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A public `to.call{value: amount}` (or `.transfer` / `.send`) where `to`
    # is just a parameter lets anyone point the payout at themselves and drain
    # the contract. Pull to msg.sender, bind `to` to the caller or a stored
    # recipient, or restrict the function.
    code_lines = _code_only_lines(lines)
    for func in _iter_functions(lines):
        if func.visibility in {"internal", "private"} or func.is_view_or_pure:
            continue
        if any(ACCESS_MODIFIER_PATTERN.fullmatch(mod) for mod in func.modifiers):
            continue
        params = set(_address_param_names(_callable_params(func.header)))
        if not params:
            continue
        source = "\n".join(code_lines[func.start_line - 1 : func.end_line])
        rewritten = source.replace("_msgSender()", "msg.sender")
        if (
            SENDER_GUARD_PATTERN.search(rewritten) or _has_auth_check(rewritten)
        ) and not any(
            re.search(FROM_SENDER_CHECK_FMT.format(name=re.escape(name)), rewritten)
            for name in params
        ):
            continue
        reported: set[int] = set()
        for offset, receiver in _iter_eth_send_receivers(source):
            name = _eth_recipient_name(receiver)
            if name not in params or _eth_recipient_is_bound(source, name):
                continue
            line_no = func.start_line + source[:offset].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            if line_no in reported:
                continue
            reported.add(line_no)
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A068",
                severity="HIGH",
                message=ARBITRARY_ETH_SEND_MESSAGE.format(name=name),
                line_text=lines[line_no - 1].rstrip(),
            )


# --- A069: address(this).balance used as the ETH amount just received ---
THIS_ETH_BALANCE_PATTERN = re.compile(
    r"\b(?:address\s*\(\s*this\s*\)|this)\s*\.\s*balance\b",
    re.IGNORECASE,
)
THIS_ETH_BALANCE_MESSAGE = (
    "address(this).balance is used as the ETH amount just received; a donation "
    "can inflate it. Credit msg.value, or the balance delta."
)
ETH_SEND_AMOUNT_BEFORE = re.compile(
    r"(?:\bvalue\s*:|\.value\s*\(|\.\s*(?:transfer|send)\s*\()\s*$",
    re.IGNORECASE,
)


def _is_eth_send_amount(text: str, start: int) -> bool:
    """True if ``text[start:]`` is the amount of ``call{value:}`` / ``transfer`` / ``send``."""
    return bool(ETH_SEND_AMOUNT_BEFORE.search(text[:start]))


def _detect_this_balance_as_received(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # In a payable function the contract's whole balance is not "what just
    # arrived": anyone can donate ETH first and inflate the credit. Use
    # msg.value, or snapshot the balance and subtract. Sending the balance
    # out (a sweep) is left alone, as are comparisons and view helpers.
    code_lines = _code_only_lines(lines)
    for func in _iter_functions(lines, include_constructors=True):
        if func.is_view_or_pure:
            continue
        if not _header_is_payable(func.header, func.name):
            continue
        source = "\n".join(code_lines[func.start_line - 1 : func.end_line])
        reported: set[int] = set()
        for match in THIS_ETH_BALANCE_PATTERN.finditer(source):
            if _expr_is_subtracted(source, match.start(), match.end()):
                continue
            if _expr_is_relational(source, match.start(), match.end()):
                continue
            if _is_eth_send_amount(source, match.start()):
                continue
            line_no = func.start_line + source[: match.start()].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            if line_no in reported:
                continue
            reported.add(line_no)
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A069",
                severity="HIGH",
                message=THIS_ETH_BALANCE_MESSAGE,
                line_text=lines[line_no - 1].rstrip(),
            )


# --- A070: payable multicall that delegatecalls (msg.value is shared) ---
DELEGATECALL_USE_PATTERN = re.compile(
    r"(?:"
    r"\.\s*delegatecall\s*(?:\{[^{}]*\})?\s*\("
    r"|\bfunctionDelegateCall(?:WithValue)?\b"
    r"|\bdelegatecall\s*\("
    r")",
    re.IGNORECASE,
)
IDENT_CALL_PATTERN = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?:\{[^{}]*\})?\s*\("
)
MSG_VALUE_REQUIRE_ZERO_PATTERN = re.compile(
    r"require\s*\(\s*(?:msg\.value\s*(?:==|<=)\s*0|0\s*==\s*msg\.value)\b",
    re.IGNORECASE,
)
MSG_VALUE_IF_ABORT_PATTERN = re.compile(
    r"if\s*\(\s*(?:msg\.value\s*(?:!=|>)\s*0|0\s*!=\s*msg\.value)\s*\)\s*"
    r"(?:\{[^{}]*\b(?:revert|return)\b|\b(?:revert|return)\b)",
    re.IGNORECASE,
)
_MULTICALL_NAMES = frozenset(
    {
        "multicall",
        "multicallwithgas",
        "multicallwithnodecheck",
        "multicallwithgasprotection",
        "aggregate",
        "aggregate3",
        "aggregate3value",
        "tryaggregate",
        "tryblockandaggregate",
        "batch",
        "batchcall",
        "batchexecute",
        "executebatch",
        "runbatch",
        "forwardbatch",
        "multisend",
        "multidelegatecall",
        "multicallunchecked",
    }
)
PAYABLE_MULTICALL_MESSAGE = (
    'Payable "{name}" delegatecalls in a batch, so msg.value is shared across '
    "every subcall. Drop payable, or require msg.value == 0 before the loop."
)


def _is_batch_name(name: str) -> bool:
    """True for OpenZeppelin / Multicall3 / Gnosis-style batch entry points."""
    folded = name.replace("_", "").lower()
    if folded in _MULTICALL_NAMES:
        return True
    return "multicall" in folded or folded.startswith("multisend")


def _rejects_msg_value(text: str) -> bool:
    """True if ``text`` requires ``msg.value`` to be 0, or aborts when it is not."""
    if MSG_VALUE_REQUIRE_ZERO_PATTERN.search(text):
        return True
    return bool(MSG_VALUE_IF_ABORT_PATTERN.search(text))


def _has_delegatecall_use(text: str) -> bool:
    return bool(DELEGATECALL_USE_PATTERN.search(text))


def _loop_contains_delegatecall(source: str) -> bool:
    """True if a ``for`` / ``while`` body in ``source`` makes a delegatecall."""
    for start, _kind, _inner in _iter_loop_headers(source):
        body_span = _loop_body(source, start)
        if body_span is None:
            continue
        if _has_delegatecall_use(body_span[1]):
            return True
    return False


def _functions_by_name(functions: list[_FunctionInfo]) -> dict[str, list[_FunctionInfo]]:
    by_name: dict[str, list[_FunctionInfo]] = {}
    for func in functions:
        by_name.setdefault(func.name, []).append(func)
    return by_name


def _function_code(code_lines: list[str], func: _FunctionInfo) -> str:
    return "\n".join(code_lines[func.start_line - 1 : func.end_line])


def _reachable_code(
    func: _FunctionInfo,
    code_lines: list[str],
    by_name: dict[str, list[_FunctionInfo]],
    *,
    depth: int = 2,
) -> str:
    """This function's source plus same-file callees a couple of hops away."""
    parts = [_function_code(code_lines, func)]
    seen = {id(func)}
    frontier = list(IDENT_CALL_PATTERN.findall(parts[0]))
    hop = 0
    while frontier and hop < depth:
        hop += 1
        nxt: list[str] = []
        for name in frontier:
            for helper in by_name.get(name, ()):
                if id(helper) in seen:
                    continue
                seen.add(id(helper))
                helper_src = _function_code(code_lines, helper)
                parts.append(helper_src)
                nxt.extend(IDENT_CALL_PATTERN.findall(helper_src))
        frontier = nxt
    return "\n".join(parts)


def _detect_payable_multicall_delegatecall(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # A payable multicall that delegatecalls each subcall leaves msg.value
    # unchanged, so batching deposit() twice credits twice the ETH sent.
    # Drop payable, require msg.value == 0, or use call instead of delegatecall.
    # A single payable proxy delegatecall (no batch) is left alone.
    code_lines = _code_only_lines(lines)
    functions = [
        func
        for func in _iter_functions(lines)
        if func.name not in {"constructor", "receive", "fallback"}
    ]
    by_name = _functions_by_name(functions)
    modifiers_by_name = {mod.name: mod for mod in _iter_modifiers(lines)}
    for func in functions:
        if func.visibility in {"internal", "private"} or func.is_view_or_pure:
            continue
        if not _header_is_payable(func.header, func.name):
            continue
        if ignore_next_lines and func.start_line in ignore_next_lines:
            continue
        own = _function_code(code_lines, func)
        if _rejects_msg_value(own):
            continue
        guarded = False
        for mod in func.modifiers:
            info = modifiers_by_name.get(mod)
            if info is None:
                continue
            if _rejects_msg_value(_function_code(code_lines, info)):
                guarded = True
                break
        if guarded:
            continue
        combined = _reachable_code(func, code_lines, by_name)
        if not _has_delegatecall_use(combined):
            continue
        if not (_is_batch_name(func.name) or _loop_contains_delegatecall(combined)):
            continue
        yield Finding(
            file_path=file_path,
            line_number=func.start_line,
            code="A070",
            severity="HIGH",
            message=PAYABLE_MULTICALL_MESSAGE.format(name=func.name),
            line_text=lines[func.start_line - 1].rstrip(),
        )


# --- A071: call{value: msg.value} forwarded more than once in one function ---
_MSG_VALUE_AMOUNT = r"(?:uint(?:256)?\s*\(\s*)?msg\s*\.\s*value\s*\)?"
MSG_VALUE_FORWARD_PATTERN = re.compile(
    r"(?:"
    r"\.\s*call\s*\{[^{}]*?\bvalue\s*:\s*" + _MSG_VALUE_AMOUNT + r"\s*[,}]"
    r"|\.\s*call\s*\.\s*value\s*\(\s*" + _MSG_VALUE_AMOUNT + r"\s*\)"
    r"|\.\s*(?:transfer|send)\s*\(\s*" + _MSG_VALUE_AMOUNT + r"\s*\)"
    r"|\bsendValue\s*\(\s*[^,;{}]+,\s*" + _MSG_VALUE_AMOUNT + r"\s*\)"
    r")"
)
_CONTROL_WORD_PATTERN = re.compile(r"\b(if|else|for|while|do|try|catch)\b")
_EXIT_STMT_PATTERN = re.compile(r"(?:return|revert)\b")
_WS = " \t\r\n"
DOUBLE_MSG_VALUE_MESSAGE = (
    '"{name}" forwards msg.value {count} times, so the same payment can be sent '
    "more than once. Forward msg.value once, or split it into per-recipient amounts."
)


@dataclass
class _Scope:
    """A brace block or a brace-less branch body, with where it sits in control flow."""

    kind: str  # "if", "loop", "try", "catch", "block"
    start: int
    end: int
    parent: _Scope | None
    owner: int = -1  # if-chain id for "if", try id for "try" / "catch"
    arm: int = -1  # which arm of the if chain (0 = then, 1 = first else, ...)


@dataclass
class _IfChain:
    """An ``if`` with its ``else if`` / ``else`` arms."""

    start: int
    end: int = -1
    has_else: bool = False
    arms: list[_Scope] = field(default_factory=list)
    all_arms_exit: bool = False


def _skip_ws(source: str, index: int) -> int:
    while index < len(source) and source[index] in _WS:
        index += 1
    return index


def _word_at(source: str, index: int, word: str) -> bool:
    if not source.startswith(word, index):
        return False
    end = index + len(word)
    if end < len(source) and (source[end].isalnum() or source[end] == "_"):
        return False
    return True


def _balanced_end(source: str, index: int, open_ch: str, close_ch: str) -> int:
    depth = 0
    while index < len(source):
        if source[index] == open_ch:
            depth += 1
        elif source[index] == close_ch:
            depth -= 1
            if depth == 0:
                return index + 1
        index += 1
    return len(source)


def _plain_statement_end(source: str, index: int) -> int:
    """End of a statement that starts at ``index`` and is not a control statement."""
    paren = 0
    while index < len(source):
        ch = source[index]
        if ch == "(":
            paren += 1
        elif ch == ")":
            paren -= 1
        elif ch == "{":
            index = _balanced_end(source, index, "{", "}")
            continue
        elif ch == ";" and paren <= 0:
            return index + 1
        elif ch == "}" and paren <= 0:
            return index
        index += 1
    return len(source)


def _try_body_brace(source: str, index: int) -> int:
    """Opening brace of a ``try`` body, skipping ``call{value: ...}`` option braces."""
    seek = index
    while True:
        brace = source.find("{", seek)
        if brace == -1:
            return -1
        before = source[:brace].rstrip()
        if not re.search(r"\b(?:call|delegatecall|staticcall)$", before):
            return brace
        seek = _balanced_end(source, brace, "{", "}")


class _ScopeParser:
    def __init__(self, source: str) -> None:
        self.source = source
        self.scopes: list[_Scope] = []
        self.chains: list[_IfChain] = []
        self.stack: list[_Scope] = []

    def parent(self) -> _Scope | None:
        return self.stack[-1] if self.stack else None

    def parse_range(self, start: int, stop: int) -> None:
        index = start
        while index < stop:
            index = _skip_ws(self.source, index)
            if index >= stop:
                break
            if self.source[index] in "};":
                index += 1
                continue
            nxt = self.parse_statement(index)
            index = nxt if nxt > index else index + 1

    def parse_body(self, index: int, scope: _Scope) -> int:
        """Parse a branch body at ``index`` into ``scope``; return the body end."""
        source = self.source
        index = _skip_ws(source, index)
        scope.start = index
        self.scopes.append(scope)
        self.stack.append(scope)
        if index < len(source) and source[index] == "{":
            close = _balanced_end(source, index, "{", "}")
            self.parse_range(index + 1, close - 1)
            scope.end = close
        else:
            scope.end = self.parse_statement(index) if index < len(source) else index
        self.stack.pop()
        return scope.end

    def parse_if(self, index: int, chain: _IfChain | None, arm: int) -> int:
        source = self.source
        index = _skip_ws(source, index + 2)
        if index < len(source) and source[index] == "(":
            index = _balanced_end(source, index, "(", ")")
        if chain is None:
            chain = _IfChain(start=index)
            self.chains.append(chain)
        chain_id = self.chains.index(chain)
        scope = _Scope("if", index, index, self.parent(), chain_id, arm)
        chain.arms.append(scope)
        end = self.parse_body(index, scope)
        after = _skip_ws(source, end)
        if _word_at(source, after, "else"):
            rest = _skip_ws(source, after + 4)
            if _word_at(source, rest, "if"):
                end = self.parse_if(rest, chain, arm + 1)
            else:
                chain.has_else = True
                else_scope = _Scope("if", rest, rest, self.parent(), chain_id, arm + 1)
                chain.arms.append(else_scope)
                end = self.parse_body(rest, else_scope)
        if arm == 0:
            chain.end = end
        return end

    def parse_statement(self, index: int) -> int:
        source = self.source
        index = _skip_ws(source, index)
        if index >= len(source):
            return index
        word = _CONTROL_WORD_PATTERN.match(source, index)
        kind = word.group(1) if word else ""
        if kind == "if":
            return self.parse_if(index, None, 0)
        if kind in {"for", "while"}:
            head = _skip_ws(source, index + len(kind))
            if head < len(source) and source[head] == "(":
                head = _balanced_end(source, head, "(", ")")
            return self.parse_body(head, _Scope("loop", head, head, self.parent()))
        if kind == "do":
            scope = _Scope("loop", index, index, self.parent())
            end = self.parse_body(index + 2, scope)
            tail = _skip_ws(source, end)
            if _word_at(source, tail, "while"):
                tail = _skip_ws(source, tail + 5)
                if tail < len(source) and source[tail] == "(":
                    tail = _balanced_end(source, tail, "(", ")")
                tail = _skip_ws(source, tail)
                if tail < len(source) and source[tail] == ";":
                    tail += 1
            scope.end = tail
            return tail
        if kind == "try":
            brace = _try_body_brace(source, index)
            if brace == -1:
                return len(source)
            try_id = len(self.scopes) + 1
            # Start at the ``try`` keyword so a call in the try expression
            # (``try a.call{value: msg.value}("")``) belongs to the try arm.
            scope = _Scope("try", index, brace, self.parent(), try_id)
            end = self.parse_body(brace, scope)
            scope.start = index
            while True:
                nxt = _skip_ws(source, end)
                if not _word_at(source, nxt, "catch"):
                    break
                body = _skip_ws(source, nxt + 5)
                if body < len(source) and source[body] not in "{(":
                    while body < len(source) and (source[body].isalnum() or source[body] == "_"):
                        body += 1
                    body = _skip_ws(source, body)
                if body < len(source) and source[body] == "(":
                    body = _skip_balanced_safe(source, body)
                catch_scope = _Scope("catch", body, body, self.parent(), try_id)
                end = self.parse_body(body, catch_scope)
            return end
        if source[index] == "{":
            return self.parse_body(index, _Scope("block", index, index, self.parent()))
        return _plain_statement_end(source, index)


def _skip_balanced_safe(source: str, index: int) -> int:
    return _balanced_end(source, index, "(", ")")


def _scope_chain(scope: _Scope | None) -> list[_Scope]:
    out: list[_Scope] = []
    while scope is not None:
        out.append(scope)
        scope = scope.parent
    return out


def _innermost_scope(scopes: list[_Scope], pos: int) -> _Scope | None:
    best: _Scope | None = None
    for scope in scopes:
        if scope.start <= pos < scope.end and (best is None or scope.start >= best.start):
            best = scope
    return best


def _direct_children(scopes: list[_Scope], scope: _Scope) -> list[_Scope]:
    return [child for child in scopes if child.parent is scope]


def _body_always_exits(
    source: str, scope: _Scope, scopes: list[_Scope], chains: list[_IfChain], depth: int = 0
) -> bool:
    """True if control never leaves ``scope`` other than by return / revert."""
    if depth > 20:
        return False
    start = scope.start
    if start < len(source) and source[start] == "{":
        start += 1
    end = scope.end
    while end > start and source[end - 1] in _WS + "}":
        end -= 1
    if end <= start:
        return False
    children = _direct_children(scopes, scope)
    # find the last statement: a child control structure or a plain statement
    last_child = max(children, key=lambda c: c.end, default=None)
    tail_after_child = -1
    if last_child is not None:
        tail_after_child = _skip_ws(source, last_child.end)
        if tail_after_child < len(source) and source[tail_after_child] == ";":
            tail_after_child = _skip_ws(source, tail_after_child + 1)
    if last_child is not None and tail_after_child >= end:
        if last_child.kind == "block":
            return _body_always_exits(source, last_child, scopes, chains, depth + 1)
        if last_child.kind == "if":
            return chains[last_child.owner].all_arms_exit
        return False
    # plain last statement: does it start with return / revert?
    prev = start
    for idx in range(start, end):
        if source[idx] in ";}":
            if any(c.start <= idx < c.end for c in children):
                continue
            if idx < end - 1 or source[idx] == "}":
                prev = max(prev, idx + 1)
    tail = source[prev:end].strip()
    if _EXIT_STMT_PATTERN.match(tail):
        return True
    # brace-less body that is itself a return, e.g. ``if (x) return;``
    return bool(_EXIT_STMT_PATTERN.match(source[start:end].strip())) and not children


def _resolve_exits(
    source: str, scopes: list[_Scope], chains: list[_IfChain]
) -> dict[int, bool]:
    for chain in chains:
        if chain.end == -1:
            chain.end = max((arm.end for arm in chain.arms), default=chain.start)
    order = sorted(range(len(chains)), key=lambda i: chains[i].end - chains[i].start)
    exits: dict[int, bool] = {}
    for scope in sorted(scopes, key=lambda s: s.end - s.start):
        if scope.kind == "if":
            exits[id(scope)] = _body_always_exits(source, scope, scopes, chains)
    arm_exits = exits
    for i in order:
        chain = chains[i]
        if not chain.has_else:
            chain.all_arms_exit = False
            continue
        chain.all_arms_exit = all(exits.get(id(arm), False) for arm in chain.arms)
    return arm_exits


def _sends_are_exclusive(
    a: int,
    b: int,
    source: str,
    scopes: list[_Scope],
    chains: list[_IfChain],
    arm_exit: dict[int, bool],
) -> bool:
    """True if the forwards at ``a`` and ``b`` cannot both happen in one call."""
    chain_a = _scope_chain(_innermost_scope(scopes, a))
    chain_b = _scope_chain(_innermost_scope(scopes, b))
    ids_a = {id(s) for s in chain_a}
    ids_b = {id(s) for s in chain_b}
    # Different arms of one if / else if / else chain never both run. Compare the
    # outermost arm of that chain on each side, so an if nested inside an arm
    # still counts as part of that arm.
    arms_a: dict[int, int] = {}
    arms_b: dict[int, int] = {}
    for x in reversed(chain_a):
        if x.kind == "if":
            arms_a.setdefault(x.owner, x.arm)
    for y in reversed(chain_b):
        if y.kind == "if":
            arms_b.setdefault(y.owner, y.arm)
    for owner, arm in arms_a.items():
        if owner in arms_b and arms_b[owner] != arm:
            return True
    for x in chain_a:
        for y in chain_b:
            if x is y:
                continue
            if {x.kind, y.kind} == {"try", "catch"} and x.owner == y.owner:
                return True
    # A send inside an arm that always returns / reverts cannot be followed by a
    # send placed after the whole if statement.
    for x in chain_a:
        if x.kind == "if" and id(x) not in ids_b:
            if arm_exit.get(id(x)) and chains[x.owner].end <= b:
                return True
    for y in chain_b:
        if y.kind == "if" and id(y) not in ids_a:
            if arm_exit.get(id(y)) and chains[y.owner].end <= a:
                return True
    lo, hi = min(a, b), max(a, b)
    for match in re.finditer(r"\b(?:return|revert)\b", source[lo:hi]):
        pos = lo + match.start()
        holder = _scope_chain(_innermost_scope(scopes, pos))
        conditional = False
        for scope in holder:
            if id(scope) in ids_a and id(scope) in ids_b:
                break
            if scope.kind != "block":
                conditional = True
                break
        semi = source.find(";", pos)
        if not conditional and semi != -1 and semi < hi:
            return True
    return False


def _detect_double_msg_value_forward(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # msg.value stays the same after it is forwarded. A function that sends
    # call{value: msg.value} (or transfer / send of msg.value) twice can pay
    # the same ETH out twice when the contract holds enough balance.
    code_lines = _code_only_lines(lines)
    for func in _iter_functions(lines, include_constructors=True):
        source = "\n".join(code_lines[func.start_line - 1 : func.end_line])
        sites = [m.start() for m in MSG_VALUE_FORWARD_PATTERN.finditer(source)]
        if len(sites) < 2:
            continue
        parser = _ScopeParser(source)
        # The slice can start mid-line ("contract C { function f..."), so look for
        # the body brace after this function's own parameter list.
        name_at = source.find(func.name)
        params_at = source.find("(", name_at if name_at != -1 else 0)
        body = (
            source.find("{", _balanced_end(source, params_at, "(", ")"))
            if params_at != -1
            else source.find("{")
        )
        parser.parse_range(body + 1 if body != -1 else 0, len(source))
        scopes, chains = parser.scopes, parser.chains
        arm_exit = _resolve_exits(source, scopes, chains)
        pairs = [
            (a, b)
            for i, a in enumerate(sites)
            for b in sites[i + 1 :]
            if not _sends_are_exclusive(a, b, source, scopes, chains, arm_exit)
        ]
        if not pairs:
            continue
        line_no = func.start_line + source[: pairs[0][1]].count("\n")
        if ignore_next_lines and line_no in ignore_next_lines:
            continue
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A071",
            severity="HIGH",
            message=DOUBLE_MSG_VALUE_MESSAGE.format(name=func.name, count=len(sites)),
            line_text=lines[line_no - 1].rstrip(),
        )


# --- A072: ERC-1155 _mint / _mintBatch without onERC1155Received ---
_UNSAFE_ERC1155_MINT = re.compile(r"(?<![\w])_mint\s*\(")
_UNSAFE_ERC1155_MINT_BATCH = re.compile(r"(?<![\w])_mintBatch\s*\(")
_UNSAFE_ERC1155_TRANSFER = re.compile(r"(?<![\w])transferFrom\s*\(")
THIS_RECEIVER = re.compile(r"^address\s*\(\s*this\s*\)$", re.IGNORECASE)
ERC1155_ACCEPTANCE = re.compile(
    r"\b(?:_doSafeTransferAcceptanceCheck|_doSafeBatchTransferAcceptanceCheck|"
    r"onERC1155Received|onERC1155BatchReceived)\s*\(",
    re.IGNORECASE,
)
UNSAFE_ERC1155_MESSAGE = (
    "ERC-1155 {kind} sends to an arbitrary receiver without onERC1155Received; "
    "a contract that cannot handle the token will never recover it. Call "
    "_doSafeTransferAcceptanceCheck after the mint, or use safeTransferFrom."
)


def _erc1155_markers() -> tuple[str, ...]:
    return (
        "balanceOfBatch",
        "safeBatchTransferFrom",
        "IERC1155",
        "ERC1155",
        "onERC1155Received",
        "onERC1155BatchReceived",
        "IERC1155Receiver",
    )


def _contract_looks_like_erc1155(lines: list[str], info: _ContractInfo) -> bool:
    """True when this contract, not the rest of the file, looks like ERC-1155."""
    if any("1155" in base for base in info.bases):
        return True
    text = "\n".join(_code_only_lines(lines[info.start_line - 1 : info.end_line]))
    return any(marker in text for marker in _erc1155_markers())


def _first_call_arg(source: str, match: re.Match[str]) -> str:
    args = _extract_paren_args(source, match.end() - 1)
    if not args:
        return ""
    parts = _split_top_level_args(args)
    return parts[0] if parts else ""


def _detect_unsafe_erc1155_transfer(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # OpenZeppelin ERC-1155 `_mint` / `_mintBatch` do not call
    # onERC1155Received. A contract receiver that cannot transfer the token
    # out is stuck. An acceptance check in the same function (or a helper),
    # minting to address(this), and safeTransferFrom stay quiet. ERC-20 /
    # ERC-721 `_mint` in a neighbouring contract is left alone.
    code_lines = _code_only_lines(lines)
    functions = list(_iter_functions(lines))
    by_name = _functions_by_name(functions)
    for info in _iter_contracts(lines):
        if info.kind != "contract" or not _contract_looks_like_erc1155(lines, info):
            continue
        for func in functions:
            if not (info.start_line <= func.start_line <= info.end_line):
                continue
            source = _function_code(code_lines, func)
            combined = _reachable_code(func, code_lines, by_name)
            if ERC1155_ACCEPTANCE.search(combined):
                continue
            for pattern, kind in (
                (_UNSAFE_ERC1155_MINT_BATCH, "_mintBatch()"),
                (_UNSAFE_ERC1155_MINT, "_mint()"),
                (_UNSAFE_ERC1155_TRANSFER, "transferFrom()"),
            ):
                for match in pattern.finditer(source):
                    if _preceded_by_function(source, match.start()):
                        continue
                    if kind == "_mint()":
                        args = _extract_paren_args(source, match.end() - 1)
                        parts = _split_top_level_args(args or "")
                        if len(parts) < 3:
                            continue
                    first = _first_call_arg(source, match)
                    if first and THIS_RECEIVER.fullmatch(_unwrap_parens(first)):
                        continue
                    line_no = func.start_line + source[: match.start()].count("\n")
                    if ignore_next_lines and line_no in ignore_next_lines:
                        continue
                    yield Finding(
                        file_path=file_path,
                        line_number=line_no,
                        code="A072",
                        severity="HIGH",
                        message=UNSAFE_ERC1155_MESSAGE.format(kind=kind),
                        line_text=lines[line_no - 1].rstrip(),
                    )


# --- A073: token receiver callback that does not require operator is this ---
RECEIVER_CALLBACK_NAMES = frozenset(
    {
        "onerc721received",
        "onerc1155received",
        "onerc1155batchreceived",
    }
)
UNCHECKED_RECEIVER_CALLBACK_MESSAGE = (
    'Token receiver callback "{name}" never requires that the operator is this '
    "contract, so anyone can transfer a token in and run the hook. Require "
    "operator == address(this), or that msg.sender is the token."
)


def _is_token_receiver_callback(func: _FunctionInfo) -> bool:
    if func.name.lower() not in RECEIVER_CALLBACK_NAMES:
        return False
    if func.is_view_or_pure:
        return False
    return func.visibility not in {"internal", "private"}


def _source_has_side_effect(source: str) -> bool:
    """True if ``source`` writes storage or makes an external call."""
    for line in source.splitlines():
        if _looks_like_state_write(line):
            return True
        if EXTERNAL_INTERACTION_PATTERN.search(line):
            return True
    return False


def _callback_checks_operator(source: str, operator: str | None) -> bool:
    """True if the callback binds ``operator`` or authenticates ``msg.sender``."""
    header, _, body = source.partition("{")
    if ACCESS_MODIFIER_PATTERN.search(header):
        return True
    if CALLBACK_POOL_CHECK.search(header) or CALLBACK_POOL_CHECK.search(body):
        return True
    if operator and _bare_name_has_identity_check(source, operator):
        return True
    return _has_auth_check(body)


def _detect_unchecked_receiver_callback(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # onERC721Received / onERC1155Received run when a token is transferred in.
    # If the hook credits a deposit or calls out, anyone can safeTransferFrom
    # a junk token and hijack it. Require operator == address(this) (this
    # contract pulled the token) or that msg.sender is the expected token.
    # A callback that only returns the magic selector is left alone.
    code_lines = _code_only_lines(lines)
    functions = list(_iter_functions(lines))
    by_name = _functions_by_name(functions)
    for func in functions:
        if not _is_token_receiver_callback(func):
            continue
        if ignore_next_lines and func.start_line in ignore_next_lines:
            continue
        source = _function_code(code_lines, func)
        combined = _reachable_code(func, code_lines, by_name)
        if not _source_has_side_effect(combined):
            continue
        addrs = _address_param_names(_callable_params(func.header))
        operator = addrs[0] if addrs else None
        if _callback_checks_operator(source, operator):
            continue
        yield Finding(
            file_path=file_path,
            line_number=func.start_line,
            code="A073",
            severity="HIGH",
            message=UNCHECKED_RECEIVER_CALLBACK_MESSAGE.format(name=func.name),
            line_text=lines[func.start_line - 1].rstrip(),
        )


# --- A074: replay guard keyed by the signature bytes, no low-s check ---
SIGNATURE_BYTES_PARAM_PATTERN = re.compile(
    r"\bbytes\s+(?:(?:memory|calldata)\s+)?(?P<name>[A-Za-z_]\w*)"
)
# Half of the secp256k1 curve order, the usual upper bound for s.
LOW_S_GUARD_PATTERN = re.compile(
    r"5d576e7357a4501ddfe92f46681b20a0"
    r"|7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0"
    r"|secp256k1"
    r"|half_?\w*order"
    r"|malleab"
    r"|\bECDSA\s*\."
    r"|\b(?:uint256\s*\(\s*)?_?s\s*\)?\s*(?:<=|<)\s*"
    r"|\b(?:uint256\s*\(\s*)?_?s\s*\)?\s*(?:>=|>)\s*\w*(?:HALF|Half|half)",
    re.IGNORECASE,
)
PACKED_RSV_KEY_PATTERN = re.compile(
    r"keccak256\s*\(\s*abi\.encodePacked\s*\((?P<args>[^()]*)\)\s*\)",
    re.IGNORECASE,
)
SIGNATURE_MALLEABILITY_MESSAGE = (
    'Replay guard in "{name}" is keyed by the signature bytes, and s is never '
    "checked against the lower half of the curve. The twin signature (n - s) "
    "passes ecrecover too and gets a fresh key, so it can be replayed. Reject "
    "high s, or key the guard by the signer and nonce or by the digest."
)


def _bytes_signature_params(header: str) -> list[str]:
    params = _callable_params(header)
    names = []
    for match in SIGNATURE_BYTES_PARAM_PATTERN.finditer(params):
        name = match.group("name")
        if "sig" in name.lower():
            names.append(name)
    return names


def _keyed_by_signature_bytes(source: str, sig_names: list[str]) -> int | None:
    """Offset of a mapping access keyed by the raw signature bytes, if any."""
    for name in sig_names:
        escaped = re.escape(name)
        direct = re.compile(
            r"\[\s*(?:keccak256\s*\(\s*(?:abi\.encode(?:Packed)?\s*\(\s*)?)?"
            + escaped
            + r"\s*\)*\s*\]"
        )
        match = direct.search(source)
        if match:
            return match.start()
        # bytes32 key = keccak256(sig); ... used[key]
        alias = re.compile(
            r"\b(?P<alias>[A-Za-z_]\w*)\s*=\s*keccak256\s*\(\s*"
            r"(?:abi\.encode(?:Packed)?\s*\(\s*)?" + escaped + r"\s*\)*\s*;"
        )
        for found in alias.finditer(source):
            use = re.search(
                r"\[\s*" + re.escape(found.group("alias")) + r"\s*\]",
                source[found.end() :],
            )
            if use:
                return found.start()
    for found in PACKED_RSV_KEY_PATTERN.finditer(source):
        args = {a.strip() for a in found.group("args").split(",")}
        if not any(re.fullmatch(r"_?s\w*", a) for a in args):
            continue
        before = source[: found.start()].rstrip()
        after = source[found.end() :].lstrip()
        if before.endswith("[") and after.startswith("]"):
            return found.start()
        assigned = re.search(r"\b([A-Za-z_]\w*)\s*=\s*$", before)
        if assigned and re.search(
            r"\[\s*" + re.escape(assigned.group(1)) + r"\s*\]", source[found.end() :]
        ):
            return found.start()
    return None


def _detect_signature_malleability(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # ecrecover accepts both s and n - s. When the contract remembers used
    # signatures by hashing the signature bytes (or r, s, v), the twin
    # signature hashes to a new key and can be replayed. Reject s above
    # n / 2, or key the guard by the signer and nonce or by the digest.
    # A guard keyed by the digest, and a function that bounds s, stay quiet.
    code_lines = _code_only_lines(lines)
    functions = list(_iter_functions(lines, include_constructors=True))
    by_name = _functions_by_name(functions)
    for func in functions:
        source = _function_code(code_lines, func)
        sig_names = _bytes_signature_params(func.header)
        offset = _keyed_by_signature_bytes(source, sig_names)
        if offset is None:
            continue
        combined = _reachable_code(func, code_lines, by_name)
        callers = [
            _function_code(code_lines, other)
            for other in functions
            if other is not func and _calls_function(_function_code(code_lines, other), func.name)
        ]
        evidence = "\n".join([combined, *callers])
        if not ECRECOVER_PATTERN.search(evidence):
            continue
        if LOW_S_GUARD_PATTERN.search(evidence):
            continue
        line_no = func.start_line + source[:offset].count("\n")
        if ignore_next_lines and (
            line_no in ignore_next_lines or func.start_line in ignore_next_lines
        ):
            continue
        yield Finding(
            file_path=file_path,
            line_number=line_no,
            code="A074",
            severity="MEDIUM",
            message=SIGNATURE_MALLEABILITY_MESSAGE.format(name=func.name),
            line_text=lines[line_no - 1].rstrip(),
        )


# --- A075: ERC-777 tokensReceived without checking msg.sender is the token ---
TOKENS_RECEIVED_NAME = "tokensreceived"
TOKEN_SENDER_INDEX = re.compile(
    r"\[[^\]]*\bmsg\.sender\b[^\]]*\]"
    r"|\bis(?:Token|TrustedToken)\s*\(\s*msg\.sender",
    re.IGNORECASE,
)
UNCHECKED_TOKENS_RECEIVED_MESSAGE = (
    'ERC-777 hook "{name}" never requires that msg.sender is the token, so a '
    "fake token can credit a deposit. Require msg.sender == token, or an "
    "onlyToken modifier."
)


def _is_tokens_received(func: _FunctionInfo) -> bool:
    if func.name.lower() != TOKENS_RECEIVED_NAME:
        return False
    if func.is_view_or_pure:
        return False
    return func.visibility not in {"internal", "private"}


def _tokens_received_checks_token(source: str) -> bool:
    """True if the hook authenticates msg.sender as the expected token."""
    header, _, body = source.partition("{")
    if ACCESS_MODIFIER_PATTERN.search(header):
        return True
    if CALLBACK_POOL_CHECK.search(header) or CALLBACK_POOL_CHECK.search(body):
        return True
    if TOKEN_SENDER_INDEX.search(header) or TOKEN_SENDER_INDEX.search(body):
        return True
    return _has_auth_check(body)


def _detect_unchecked_tokens_received(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # ERC-777 calls tokensReceived on the recipient. Anyone can deploy a fake
    # token and invoke that hook, so a deposit credited here without
    # require(msg.sender == token) can be faked. An operator check is not
    # enough: the fake token chooses the operator. A hook that only returns
    # is left alone.
    code_lines = _code_only_lines(lines)
    functions = list(_iter_functions(lines))
    by_name = _functions_by_name(functions)
    # Overloads share the name; the header looks like a call, so skip them
    # when walking helpers or an empty hook would inherit a sibling's writes.
    helpers = {
        name: funcs
        for name, funcs in by_name.items()
        if name.lower() != TOKENS_RECEIVED_NAME
    }
    for func in functions:
        if not _is_tokens_received(func):
            continue
        if ignore_next_lines and func.start_line in ignore_next_lines:
            continue
        source = _function_code(code_lines, func)
        combined = _reachable_code(func, code_lines, helpers)
        if not _source_has_side_effect(combined):
            continue
        if _tokens_received_checks_token(source):
            continue
        if _tokens_received_checks_token(combined):
            continue
        yield Finding(
            file_path=file_path,
            line_number=func.start_line,
            code="A075",
            severity="HIGH",
            message=UNCHECKED_TOKENS_RECEIVED_MESSAGE.format(name=func.name),
            line_text=lines[func.start_line - 1].rstrip(),
        )


# --- A076: strict equality against this contract's own balance ---
OWN_BALANCE_PATTERN = re.compile(
    r"\baddress\s*\(\s*this\s*\)\s*\.\s*balance\b"
    r"|\bbalanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*(?:,[^()]*)?\)"
)
STRICT_EQUALITY_PATTERN = re.compile(r"[=!]=")
BALANCE_ASSIGN_PATTERN = re.compile(
    r"(?<![\w.])(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)?=(?![=>])(?P<value>[^;]*);"
)
INT_CAST_PATTERN = re.compile(r"\bu?int\d*\s*\(")
ZERO_OPERAND_PATTERN = re.compile(r"[()\s]*(?:u?int\d*\s*\(\s*)?0[()\s]*")
SNAPSHOT_NAME_PATTERN = re.compile(r"\b\w*(?:before|prev|prior|snapshot)\w*", re.IGNORECASE)
STRICT_BALANCE_MESSAGE = (
    'Strict "{op}" against this contract\'s own balance; anyone can donate a wei '
    "and break the check for good. Compare tracked accounting, or use >= / <=."
)


def _balance_receiver_start(text: str, index: int) -> int:
    """Start of the ``a.b(c)[d].`` chain that ends right before ``index``."""
    start = index
    i = len(text[:index].rstrip())
    while i > 0 and text[i - 1] == ".":
        i = len(text[: i - 1].rstrip())
        while i > 0 and text[i - 1] in ")]":
            depth = 0
            while i > 0:
                i -= 1
                if text[i] in ")]":
                    depth += 1
                elif text[i] in "([":
                    depth -= 1
                    if depth == 0:
                        break
            i = len(text[:i].rstrip())
        while i > 0 and (text[i - 1].isalnum() or text[i - 1] in "_$"):
            i -= 1
        start = i
        i = len(text[:i].rstrip())
    return start


def _mask_own_balance(expr: str) -> tuple[str, int]:
    """Replace each read of this contract's balance with ``0``; return the text and count."""
    out: list[str] = []
    last = count = 0
    for match in OWN_BALANCE_PATTERN.finditer(expr):
        out += [expr[last : max(last, _balance_receiver_start(expr, match.start()))], " 0 "]
        last = match.end()
        count += 1
    return "".join(out) + expr[last:], count


def _own_balance_uses(expr: str, names: set[str]) -> int:
    """How many times ``expr`` reads this contract's balance, directly or via ``names``."""
    rest, count = _mask_own_balance(expr)
    words = re.findall(r"(?<![\w.])[A-Za-z_]\w*", rest) if names else []
    return count + sum(word in names for word in words)


def _is_plain_arithmetic(expr: str) -> bool:
    """True if ``expr`` has no call (casts aside) and no nested condition."""
    rest = INT_CAST_PATTERN.sub("(", _mask_own_balance(expr)[0])
    return not re.search(r"\w\s*\(|[<>&|?!=]", rest)


def _left_operand(source: str, end: int) -> str:
    depth = 0
    i = end
    while i > 0:
        char = source[i - 1]
        if char in ")]":
            depth += 1
        elif char in "([":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and char in ",;{}&|?:=":
            break
        i -= 1
    return re.sub(r"^\s*return\b", "", source[i:end])


def _right_operand(source: str, start: int) -> str:
    depth = 0
    i = start
    while i < len(source):
        char = source[i]
        if char in "([":
            depth += 1
        elif char in ")]":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and char in ",;{}&|?:=":
            break
        i += 1
    return source[start:i]


def _iter_strict_balance_checks(source: str) -> Iterator[tuple[int, str]]:
    """Offset and operator of each ``==`` / ``!=`` that a donation can flip."""
    assigns = list(BALANCE_ASSIGN_PATTERN.finditer(source))
    names: set[str] = set()
    done = 0
    for match in STRICT_EQUALITY_PATTERN.finditer(source):
        while done < len(assigns) and assigns[done].end() <= match.start():
            name, value = assigns[done].group("name", "value")
            if _own_balance_uses(value, names) == 1 and _is_plain_arithmetic(value):
                names.add(name)
            else:
                names.discard(name)
            done += 1
        left = _left_operand(source, match.start())
        right = _right_operand(source, match.end())
        # Two reads are a before/after comparison, which a donation made
        # earlier cannot move.
        if _own_balance_uses(left, names) + _own_balance_uses(right, names) != 1:
            continue
        balance, other = (left, right) if _own_balance_uses(left, names) else (right, left)
        if not _is_plain_arithmetic(balance):
            continue
        if ZERO_OPERAND_PATTERN.fullmatch(other) or SNAPSHOT_NAME_PATTERN.search(other):
            continue
        yield match.start(), match.group()


def _detect_strict_balance_equality(
    lines: list[str], file_path: Path, ignore_next_lines: set[int] | None = None
) -> Iterator[Finding]:
    # Tokens can be sent to any address, and selfdestruct or a block reward
    # pushes ETH past a reverting receive. One extra wei makes `==` false
    # forever, so a check that gates a withdrawal or a phase change locks up.
    code_lines = _code_only_lines(lines)
    spans = [
        (item.start_line, item.end_line)
        for item in (
            *_iter_functions(lines, include_constructors=True),
            *_iter_modifiers(lines),
        )
    ]
    reported: set[int] = set()
    for start_line, end_line in sorted(spans):
        source = "\n".join(code_lines[start_line - 1 : end_line])
        for offset, operator in _iter_strict_balance_checks(source):
            line_no = start_line + source[:offset].count("\n")
            if ignore_next_lines and line_no in ignore_next_lines:
                continue
            if line_no in reported:
                continue
            reported.add(line_no)
            yield Finding(
                file_path=file_path,
                line_number=line_no,
                code="A076",
                severity="MEDIUM",
                message=STRICT_BALANCE_MESSAGE.format(op=operator),
                line_text=lines[line_no - 1].rstrip(),
            )


_DETECTORS = (
    _detect_tx_origin,
    _detect_tx_origin_auth_comparison,
    _detect_unchecked_low_level_call,
    _detect_delegatecall_usage,
    _detect_selfdestruct_or_suicide,
    _detect_state_var_shadowing,
    _detect_block_timestamp_usage,
    _detect_pre_08_unchecked_arithmetic,
    _detect_reentrancy_prone_calls,
    _detect_missing_access_control,
    _detect_tx_gasprice_usage,
    _detect_assert_misuse,
    _detect_events_missing_critical_params,
    _detect_blockhash_misuse,
    _detect_uninitialized_address,
    _detect_missing_zero_address_check,
    _detect_magic_numbers,
    _detect_constructor_external_calls,
    _detect_payable_without_withdraw,
    _detect_incorrect_only_owner,
    _detect_ecrecover_without_signer_check,
    _detect_stipend_ether_send,
    _detect_encode_packed_collision,
    _detect_upgradeable_initializer,
    _detect_signature_replay,
    _detect_extcodesize_eoa_check,
    _detect_floating_pragma,
    _detect_unchecked_erc20_return,
    _detect_unlimited_erc20_approve,
    _detect_unbounded_storage_loop,
    _detect_prevrandao_randomness,
    _detect_unchecked_latest_round,
    _detect_unchecked_latest_answer,
    _detect_zero_slippage_swap,
    _detect_quoted_min_swap,
    _detect_zero_deadline_permit,
    _detect_amm_spot_oracle,
    _detect_msg_value_in_loop,
    _detect_zero_deadline_swap,
    _detect_balance_of_this_as_received,
    _detect_unchecked_erc4626_return,
    _detect_approve_without_zero_reset,
    _detect_unsafe_erc721_transfer,
    _detect_arbitrary_from_transfer,
    _detect_arbitrary_delegatecall_target,
    _detect_unguarded_permit,
    _detect_unchecked_param_subtraction,
    _detect_division_before_multiplication,
    _detect_timestamp_deadline,
    _detect_fee_on_transfer_credit,
    _detect_fixed_gas_call,
    _detect_unsafe_param_downcast,
    _detect_hardcoded_token_decimals,
    _detect_erc2771_raw_msg_sender,
    _detect_delete_whole_mapping,
    _detect_delete_struct_with_mapping,
    _detect_first_deposit_one_to_one,
    _detect_unguarded_authorize_upgrade,
    _detect_empty_catch,
    _detect_predictable_create2_salt,
    _detect_constant_create2_salt,
    _detect_cached_domain_separator,
    _detect_eip712_domain_fields,
    _detect_missing_eip712_prefix,
    _detect_stale_signature_nonce,
    _detect_unauthenticated_flash_callback,
    _detect_unchecked_flash_initiator,
    _detect_arbitrary_eth_send,
    _detect_this_balance_as_received,
    _detect_payable_multicall_delegatecall,
    _detect_double_msg_value_forward,
    _detect_unsafe_erc1155_transfer,
    _detect_unchecked_receiver_callback,
    _detect_signature_malleability,
    _detect_unchecked_tokens_received,
    _detect_strict_balance_equality,
)



_DETECTOR_CODE = {
    _detect_tx_origin: "A001",
    _detect_tx_origin_auth_comparison: "A014",
    _detect_unchecked_low_level_call: "A002",
    _detect_delegatecall_usage: "A003",
    _detect_selfdestruct_or_suicide: "A004",
    _detect_state_var_shadowing: "A005",
    _detect_block_timestamp_usage: "A006",
    _detect_pre_08_unchecked_arithmetic: "A007",
    _detect_reentrancy_prone_calls: "A008",
    _detect_missing_access_control: "A009",
    _detect_tx_gasprice_usage: "A010",
    _detect_assert_misuse: "A011",
    _detect_events_missing_critical_params: "A012",
    _detect_blockhash_misuse: "A013",
    _detect_uninitialized_address: "A015",
    _detect_missing_zero_address_check: "A016",
    _detect_magic_numbers: "A017",
    _detect_constructor_external_calls: "A018",
    _detect_payable_without_withdraw: "A019",
    _detect_incorrect_only_owner: "A020",
    _detect_ecrecover_without_signer_check: "A021",
    _detect_stipend_ether_send: "A022",
    _detect_encode_packed_collision: "A024",
    _detect_upgradeable_initializer: "A025",
    _detect_signature_replay: "A026",
    _detect_extcodesize_eoa_check: "A027",
    _detect_floating_pragma: "A023",
    _detect_unchecked_erc20_return: "A028",
    _detect_unlimited_erc20_approve: "A030",
    _detect_unbounded_storage_loop: "A029",
    _detect_prevrandao_randomness: "A031",
    _detect_unchecked_latest_round: "A032",
    _detect_unchecked_latest_answer: "A033",
    _detect_zero_slippage_swap: "A034",
    _detect_quoted_min_swap: "A040",
    _detect_zero_deadline_permit: "A035",
    _detect_amm_spot_oracle: "A036",
    _detect_msg_value_in_loop: "A037",
    _detect_zero_deadline_swap: "A038",
    _detect_balance_of_this_as_received: "A039",
    _detect_unchecked_erc4626_return: "A041",
    _detect_approve_without_zero_reset: "A042",
    _detect_unsafe_erc721_transfer: "A043",
    _detect_arbitrary_from_transfer: "A044",
    _detect_arbitrary_delegatecall_target: "A045",
    _detect_unguarded_permit: "A046",
    _detect_unchecked_param_subtraction: "A047",
    _detect_division_before_multiplication: "A048",
    _detect_timestamp_deadline: "A049",
    _detect_fee_on_transfer_credit: "A050",
    _detect_fixed_gas_call: "A051",
    _detect_unsafe_param_downcast: "A052",
    _detect_hardcoded_token_decimals: "A053",
    _detect_erc2771_raw_msg_sender: "A054",
    _detect_delete_whole_mapping: "A055",
    _detect_delete_struct_with_mapping: "A056",
    _detect_first_deposit_one_to_one: "A057",
    _detect_unguarded_authorize_upgrade: "A058",
    _detect_empty_catch: "A059",
    _detect_predictable_create2_salt: "A060",
    _detect_constant_create2_salt: "A061",
    _detect_cached_domain_separator: "A062",
    _detect_eip712_domain_fields: "A063",
    _detect_missing_eip712_prefix: "A064",
    _detect_stale_signature_nonce: "A065",
    _detect_unauthenticated_flash_callback: "A066",
    _detect_unchecked_flash_initiator: "A067",
    _detect_arbitrary_eth_send: "A068",
    _detect_this_balance_as_received: "A069",
    _detect_payable_multicall_delegatecall: "A070",
    _detect_double_msg_value_forward: "A071",
    _detect_unsafe_erc1155_transfer: "A072",
    _detect_unchecked_receiver_callback: "A073",
    _detect_signature_malleability: "A074",
    _detect_unchecked_tokens_received: "A075",
    _detect_strict_balance_equality: "A076",
}


def format_timings(timings: dict[str, float]) -> str:
    """One stderr line of per-rule detector time, sorted by rule code."""
    if not timings:
        return "timings: (none)"
    parts = [f"{code} {timings[code] * 1000:.1f}ms" for code in sorted(timings)]
    return "timings: " + ", ".join(parts)



def scan_paths(
    paths: Iterable[str],
    include: Sequence[str] | None = None,
    exclude: Sequence[str] | None = None,
    cache: ScanCache | None = None,
    timings: dict[str, float] | None = None,
    jobs: int = 1,
) -> list[Finding]:
    """Scan every selected .sol file under paths.

    With jobs > 1 the files that miss the cache are scanned in that many
    worker processes. Output order matches a serial scan either way.
    """
    root_paths = [Path(p).resolve() for p in paths]
    # One slot per file in walk order; cache hits fill theirs right away.
    slots: list[list[Finding] | None] = []
    pending: list[tuple[int, Path, str, str]] = []
    for file_path in _iter_solidity_files(root_paths, include, exclude):
        try:
            data = file_path.read_bytes()
        except OSError:
            # Skip unreadable files
            continue
        digest = content_hash(data) if cache is not None else ""
        if cache is not None:
            cached = cache.get(file_path, digest)
            if cached is not None:
                slots.append(_from_cached(file_path, cached))
                continue
        pending.append((len(slots), file_path, digest, data.decode("utf-8", errors="ignore")))
        slots.append(None)

    for index, file_path, digest, file_findings in _run_pending(pending, timings, jobs):
        if cache is not None:
            cache.put(file_path, digest, [_to_cached(f) for f in file_findings])
        slots[index] = file_findings

    findings: list[Finding] = []
    for slot in slots:
        if slot:
            findings.extend(slot)
    return findings


def _run_pending(
    pending: list[tuple[int, Path, str, str]],
    timings: dict[str, float] | None,
    jobs: int,
) -> Iterator[tuple[int, Path, str, list[Finding]]]:
    if jobs <= 1 or len(pending) < 2:
        for index, file_path, digest, content in pending:
            yield index, file_path, digest, scan_source(content, file_path, timings=timings)
        return
    want_timings = timings is not None
    work = [(file_path, content, want_timings) for _, file_path, _, content in pending]
    workers = min(jobs, len(pending))
    # Small chunks keep workers busy when file sizes are uneven.
    chunksize = max(1, len(work) // (workers * 4))
    with ProcessPoolExecutor(max_workers=workers) as pool:
        results = pool.map(_scan_one, work, chunksize=chunksize)
        for (index, file_path, digest, _), (file_findings, file_timings) in zip(
            pending, results, strict=True
        ):
            if timings is not None:
                for code, elapsed in file_timings.items():
                    timings[code] = timings.get(code, 0.0) + elapsed
            yield index, file_path, digest, file_findings


def _scan_one(item: tuple[Path, str, bool]) -> tuple[list[Finding], dict[str, float]]:
    """Worker entry point: scan one file and hand back its own timings."""
    file_path, content, want_timings = item
    file_timings: dict[str, float] | None = {} if want_timings else None
    file_findings = scan_source(content, file_path, timings=file_timings)
    return file_findings, file_timings or {}


def scan_source(
    content: str,
    file_path: Path,
    timings: dict[str, float] | None = None,
) -> list[Finding]:
    """Run every detector on one file's text and apply its ignore directives."""
    lines = content.splitlines()
    file_ignore = parse_ignore_file(lines)
    if file_ignore is not None and not file_ignore.codes:
        # Whole file opted out; skip running any detector.
        return []
    # Build ignore set: for any line containing the directive, ignore the next line index.
    ignore_next_lines: set[int] = set()
    for idx, line in enumerate(lines, start=1):
        if "sibaudit:ignore-next-line" in line:
            ignore_next_lines.add(idx + 1)

    file_findings: list[Finding] = []
    for detector in _DETECTORS:
        if timings is None:
            file_findings.extend(detector(lines, file_path, ignore_next_lines))
            continue
        started = time.perf_counter()
        file_findings.extend(detector(lines, file_path, ignore_next_lines))
        elapsed = time.perf_counter() - started
        code = _DETECTOR_CODE[detector]
        timings[code] = timings.get(code, 0.0) + elapsed
    if file_ignore is not None:
        file_findings = [f for f in file_findings if not file_ignore.covers(f.code)]
    return file_findings


def _to_cached(finding: Finding) -> CachedFinding:
    return CachedFinding(
        line_number=finding.line_number,
        code=finding.code,
        severity=finding.severity,
        message=finding.message,
        line_text=finding.line_text,
    )


def _from_cached(file_path: Path, cached: list[CachedFinding]) -> list[Finding]:
    return [
        Finding(
            file_path=file_path,
            line_number=c.line_number,
            code=c.code,
            severity=c.severity,
            message=c.message,
            line_text=c.line_text,
        )
        for c in cached
    ]
