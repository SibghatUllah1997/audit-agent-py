"""Cap printed findings for ``--max-findings`` / ``SIBAUDIT_MAX_FINDINGS``."""

from __future__ import annotations

from collections.abc import Sequence

from .scanner import Finding


class MaxFindingsError(ValueError):
    """Raised when ``--max-findings`` / ``SIBAUDIT_MAX_FINDINGS`` is not a positive integer."""


def parse_max_findings(value: str | None) -> int | None:
    """Return a positive cap, or ``None`` when ``value`` is blank (unlimited)."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        limit = int(text)
    except ValueError:
        raise MaxFindingsError(f"--max-findings needs a whole number, got {value!r}") from None
    if limit < 1:
        raise MaxFindingsError(f"--max-findings must be at least 1, got {limit}")
    return limit


def cap_findings(findings: Sequence[Finding], limit: int | None) -> list[Finding]:
    """Return the first ``limit`` findings, or all of them when there is no cap."""
    if limit is None or len(findings) <= limit:
        return list(findings)
    return list(findings[:limit])


def format_cap_note(limit: int, total: int) -> str:
    """One stderr line when the printed report hides findings."""
    return f"note: showing {limit} of {total} findings (--max-findings {limit})"
