from __future__ import annotations

import json
from pathlib import Path

from sibaudit import __version__
from sibaudit.ndjson import fingerprint, format_ndjson
from sibaudit.scanner import Finding


def _finding(code: str, line: int, text: str = "x();", **kw) -> Finding:
    return Finding(
        file_path=kw.pop("path", Path("/proj/src/C.sol")),
        line_number=line,
        code=code,
        severity=kw.pop("severity", "HIGH"),
        message=kw.pop("message", "msg"),
        line_text=text,
        **kw,
    )


def _lines(raw: str) -> list[dict]:
    return [json.loads(line) for line in raw.splitlines()]


def test_clean_scan_prints_nothing() -> None:
    assert format_ndjson([]) == ""


def test_one_compact_object_per_line() -> None:
    raw = format_ndjson(
        [_finding("A001", 4, text="   return tx.origin;  ", message="risky")],
        cwd=Path("/proj"),
    )
    assert raw.endswith("\n") and raw.count("\n") == 1
    assert ": " not in raw and ", " not in raw
    (record,) = _lines(raw)
    assert record == {
        "tool": "sibaudit",
        "version": __version__,
        "rule": "A001",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "path": "src/C.sol",
        "line": 4,
        "message": "risky",
        "code": "return tx.origin;",
        "fingerprint": record["fingerprint"],
    }


def test_newlines_in_messages_stay_on_one_line() -> None:
    raw = format_ndjson([_finding("A044", 2, message="line one\nline two")], cwd=Path("/proj"))
    assert raw.count("\n") == 1
    assert _lines(raw)[0]["message"] == "line one\nline two"


def test_sorted_by_path_line_rule_regardless_of_input_order() -> None:
    findings = [
        _finding("A009", 9),
        _finding("A002", 3, path=Path("/proj/src/B.sol")),
        _finding("A005", 3),
        _finding("A001", 3),
    ]
    first = format_ndjson(findings, cwd=Path("/proj"))
    assert first == format_ndjson(list(reversed(findings)), cwd=Path("/proj"))
    assert [(r["path"], r["rule"]) for r in _lines(first)] == [
        ("src/B.sol", "A002"),
        ("src/C.sol", "A001"),
        ("src/C.sol", "A005"),
        ("src/C.sol", "A009"),
    ]


def test_fingerprint_survives_line_moves_and_reindent() -> None:
    before = _finding("A001", 4, text="return tx.origin;")
    after = _finding("A001", 40, text="        return   tx.origin;")
    assert fingerprint("src/C.sol", before) == fingerprint("src/C.sol", after)
    assert len(fingerprint("src/C.sol", before)) == 16


def test_fingerprint_changes_with_rule_path_or_statement() -> None:
    base = fingerprint("src/C.sol", _finding("A001", 4))
    assert base != fingerprint("src/D.sol", _finding("A001", 4))
    assert base != fingerprint("src/C.sol", _finding("A002", 4))
    assert base != fingerprint("src/C.sol", _finding("A001", 4, text="y();"))


def test_suggestion_only_when_present_and_line_floor() -> None:
    plain, hinted = _lines(
        format_ndjson(
            [
                _finding("A001", 0),
                _finding("A002", 2, suggestion="check the return value"),
            ],
            cwd=Path("/proj"),
        )
    )
    assert "suggestion" not in plain and plain["line"] == 1
    assert hinted["suggestion"] == "check the return value"


def test_path_outside_root_stays_absolute() -> None:
    outside = _finding("A001", 1, path=Path("/other/X.sol"))
    (record,) = _lines(format_ndjson([outside], cwd=Path("/proj")))
    assert record["path"] == "/other/X.sol"
