"""One rounding rule for a fraction shown as a whole percentage (staging QA round 4 q2 m4-1).

Python's ``round`` rounds half to even (0.625 -> 62%) while the page rounded half up (63%): the same coverage read two
ways. Every PDF percentage of a compliance coverage uses ``pct_half_up``; the page uses ``frontend/utils/percent.ts``
``percentHalfUp``, the same rule (half up on the fraction's shortest decimal form).
"""
from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any


def pct_half_up(fraction: Any) -> int:
    """``fraction`` (0..1) as a whole percentage, half up: 0.625 -> 63, 0.285 -> 29."""
    try:
        value = Decimal(repr(float(fraction))) * 100
    except (TypeError, ValueError, InvalidOperation):
        return 0
    if not value.is_finite():
        return 0
    return int(value.quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def pct_text(fraction: Any) -> str:
    """``pct_half_up`` as text ("63%"), "n/a" without a value."""
    return "n/a" if fraction is None else f"{pct_half_up(fraction)}%"


__all__ = ["pct_half_up", "pct_text"]
