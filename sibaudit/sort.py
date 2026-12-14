"""Order findings for ``--sort`` / ``SIBAUDIT_SORT``."""

from __future__ import annotations

from collections.abc import Sequence

from .config import SEVERITY_RANK
from .scanner import Finding

SORT_MODES = ("severity", "path", "rule")


class SortError(ValueError):
    """Raised when ``--sort`` / ``SIBAUDIT_SORT`` is not a known key."""


def parse_sort(value: str | None) -> str | None:
    """Return a canonical sort key, or ``None`` when ``value`` is blank."""
    if value is None:
        return None
    text = value.strip().lower()
    if not text:
        return None
    if text not in SORT_MODES:
        raise SortError(f"unknown sort {value!r}; use severity, path, or rule")
    return text


def sort_findings(findings: Sequence[Finding], mode: str) -> list[Finding]:
    """Return findings ordered by ``mode``. Ties keep their original relative order."""
    if mode == "severity":
        return sorted(
            findings,
            key=lambda f: (
                -SEVERITY_RANK.get(f.severity, 0),
                str(f.file_path),
                f.line_number,
                f.code,
            ),
        )
    if mode == "path":
        return sorted(
            findings,
            key=lambda f: (str(f.file_path), f.line_number, f.code),
        )
    if mode == "rule":
        return sorted(
            findings,
            key=lambda f: (f.code, str(f.file_path), f.line_number),
        )
    raise SortError(f"unknown sort {mode!r}; use severity, path, or rule")
