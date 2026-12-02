from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from sibaudit.cache import ScanCache
from sibaudit.cli import _parse_jobs
from sibaudit.scanner import scan_paths

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"

RISKY = """
pragma solidity 0.8.20;
contract C{n} {{
    function f() external view returns (address) {{
        return tx.origin;
    }}
}}
""".strip()


def _write_many(root: Path, count: int) -> None:
    for n in range(count):
        sub = root / f"pkg{n % 3}"
        sub.mkdir(exist_ok=True)
        (sub / f"C{n}.sol").write_text(RISKY.format(n=n) + "\n")


def _keys(findings):
    return [(str(f.file_path), f.line_number, f.code, f.message) for f in findings]


def test_parallel_matches_serial_order(tmp_path: Path) -> None:
    _write_many(tmp_path, 9)
    serial = scan_paths([str(tmp_path)])
    parallel = scan_paths([str(tmp_path)], jobs=3)
    assert serial
    assert _keys(parallel) == _keys(serial)


def test_parallel_matches_serial_on_examples() -> None:
    serial = scan_paths([str(EXAMPLES)])
    parallel = scan_paths([str(EXAMPLES)], jobs=4)
    assert _keys(parallel) == _keys(serial)


def test_parallel_merges_timings(tmp_path: Path) -> None:
    _write_many(tmp_path, 4)
    timings: dict[str, float] = {}
    scan_paths([str(tmp_path)], jobs=2, timings=timings)
    assert "A001" in timings and "A045" in timings
    assert all(value >= 0.0 for value in timings.values())


def test_parallel_fills_cache_and_mixes_hits(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    _write_many(src, 4)
    cache_file = tmp_path / "cache.json"
    cold = ScanCache.load(cache_file)
    first = scan_paths([str(src)], cache=cold, jobs=2)
    cold.save()
    # Touch one file so the warm run has both hits and a miss.
    edited = sorted(src.rglob("*.sol"))[0]
    edited.write_text(edited.read_text() + "\n// edited\n")
    warm = ScanCache.load(cache_file)
    second = scan_paths([str(src)], cache=warm, jobs=2)
    assert _keys(second) == _keys(first)
    assert _keys(second) == _keys(scan_paths([str(src)]))


def test_parse_jobs_values() -> None:
    assert _parse_jobs(None) == 1
    assert _parse_jobs("  ") == 1
    assert _parse_jobs("4") == 4
    assert _parse_jobs("0") == (os.cpu_count() or 1)
    with pytest.raises(ValueError):
        _parse_jobs("-1")
    with pytest.raises(ValueError):
        _parse_jobs("lots")


def _run(*args: str, env: dict[str, str] | None = None):
    merged = {k: v for k, v in os.environ.items() if not k.startswith("SIBAUDIT_")}
    if env:
        merged.update(env)
    return subprocess.run(
        [sys.executable, "-m", "sibaudit", "--fail-on", "never", *args],
        cwd=ROOT,
        capture_output=True,
        text=True,
        env=merged,
    )


def test_cli_jobs_output_matches_serial() -> None:
    serial = _run("--format", "json", str(EXAMPLES))
    parallel = _run("--format", "json", "--jobs", "2", str(EXAMPLES))
    assert serial.returncode == parallel.returncode == 0
    assert parallel.stdout == serial.stdout


def test_cli_jobs_env_var() -> None:
    serial = _run(str(EXAMPLES))
    parallel = _run(str(EXAMPLES), env={"SIBAUDIT_JOBS": "2"})
    assert parallel.stdout == serial.stdout


def test_cli_rejects_bad_jobs() -> None:
    result = _run("--jobs", "-2", str(EXAMPLES))
    assert result.returncode == 2
    assert "--jobs" in result.stderr
