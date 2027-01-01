"""Provider-neutral review effort presets and deterministic candidate triage.

Presets change work budgets, not the quorum, evidence authority or scope.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ReviewProfile:
    max_sessions: int
    max_seconds: int
    session_timeout: int
    source_bytes: int
    diff_lines: int
    review_lines: int
    prompt_bytes: int


PROFILES = {
    "light": ReviewProfile(9, 240, 60, 8 * 1024, 2, 4, 96 * 1024),
    "deep": ReviewProfile(96, 1800, 180, 32 * 1024, 10, 16, 1024 * 1024),
}


def triage_candidates(
    available: Sequence[str], severities: Mapping[str, tuple[str, ...]], limit: int,
) -> tuple[str, ...]:
    """Prefer reported high/error labels, then unknown, then other labels.

    These are scheduling hints, not comparable or validated risk scores.
    Keep the original sealed inventory order within each group.
    """
    def priority(ident: str) -> int:
        labels = severities[ident]
        if set(labels) & {"critical", "high", "error"}:
            return 0
        if not labels or "unknown" in labels:
            return 1
        return 2

    return tuple(sorted(available, key=priority)[:limit])
