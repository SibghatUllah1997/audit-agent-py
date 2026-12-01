from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from sibaudit.scanner import format_timings, scan_paths

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "examples" / "Vulnerable.sol"


def test_format_timings_sorts_by_rule_code() -> None:
    assert format_timings({}) == "timings: (none)"
    line = format_timings({"A043": 0.0123, "A001": 0.001})
    assert line == "timings: A001 1.0ms, A043 12.3ms"


def test_scan_paths_accumulates_per_rule_time(tmp_path: Path) -> None:
    (tmp_path / "A.sol").write_text("pragma solidity 0.8.20;\ncontract A {}\n")
    timings: dict[str, float] = {}
    scan_paths([str(tmp_path)], timings=timings)
    assert "A001" in timings and "A043" in timings
    assert timings["A001"] >= 0.0
    assert all(value >= 0.0 for value in timings.values())


def test_cli_timings_go_to_stderr() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "sibaudit", "--timings", "--format", "summary", str(SAMPLE)],
        check=False,
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert proc.stderr.startswith("timings: ")
    assert "A043 " in proc.stderr
    assert "A001 " in proc.stderr
    assert "timings:" not in proc.stdout
