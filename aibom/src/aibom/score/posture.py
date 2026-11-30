"""The AI BOM posture score and its grade: one function and one table.

Standard library only, with no package imports, so the backend PDF reports load
this very file (``backend/utilities/pdf/aibom_posture.py`` imports it by path)
instead of keeping a copy of the table: the engine's ``risk_band`` (shown by the
dashboard) and the PDF's grade say the same word for the same score (review of
#487 m2).

score = min(100, 4 x (10 critical + 5 high + 2 medium + 1 low)), then bounded by
the worst severity present. ONE band table (ruling on #505 / #498, review
6108374811), so a grade always names the worst severity found:

    worst severity   score      grade
    critical         70 to 100  F
    high             50 to 69   D
    medium           15 to 49   B, C
    low               0 to 14   A
    none              0         A

The caps: without them 32 low and 10 medium inventory rows scored 100 / F
"Critical risk" with zero critical or high findings (audit-C G-D5-4). The floors
(the worst-severity rating SonarQube uses, review 6064315680 of #505): one
Critical scored 40 / C and fell into the "Medium" filter; one Medium scored
8 / A "Low risk" and eight Lows 29 / B "Moderate risk", against the lists'
filter labels "Medium (B-C, 15-49)" and "Low (A, <15)".
"""

from __future__ import annotations

POSTURE_WEIGHTS = {"critical": 10, "high": 5, "medium": 2, "low": 1}
POSTURE_MULTIPLIER = 4
POSTURE_CAPS = (("critical", 100), ("high", 69), ("medium", 49), ("low", 14))
# the lowest score of the worst severity present (its grade's lower bound)
POSTURE_FLOORS = (("critical", 70), ("high", 50), ("medium", 15), ("low", 0))
# (lowest score of the grade, grade, band word). The PDF prints "<Band> risk".
POSTURE_GRADES = (
    (70, "F", "critical"),
    (50, "D", "high"),
    (30, "C", "elevated"),
    (15, "B", "moderate"),
    (0, "A", "low"),
)


def posture_score(critical: int, high: int, medium: int, low: int) -> int:
    """0-100 risk score from severity counts, bounded by the worst severity: at
    most its cap, at least its floor."""
    counts = {"critical": critical, "high": high, "medium": medium, "low": low}
    score = min(100, posture_weighted(critical, high, medium, low) * POSTURE_MULTIPLIER)
    cap = next((c for sev, c in POSTURE_CAPS if int(counts[sev] or 0) > 0), 0)
    worst = next((sev for sev, _ in POSTURE_CAPS if int(counts[sev] or 0) > 0), None)
    floor = dict(POSTURE_FLOORS).get(worst or "", 0)
    return max(min(score, cap), floor)


def posture_weighted(critical: int, high: int, medium: int, low: int) -> int:
    """The uncapped weighted sum (10 critical + 5 high + 2 medium + 1 low): the
    lists' second sort key, so four highs and a thousand (both 69 / D) still
    sort apart."""
    counts = {"critical": critical, "high": high, "medium": medium, "low": low}
    return sum(POSTURE_WEIGHTS[k] * max(0, int(n or 0)) for k, n in counts.items())


def posture_grade(score: float) -> tuple[str, str]:
    """``(grade, band)`` of a 0-100 score: ``("B", "moderate")`` for 29."""
    return next(
        (g, band) for floor, g, band in POSTURE_GRADES if score >= floor or floor == 0
    )


def posture_label(band: str) -> str:
    """The words a report prints for a band: ``"Moderate risk"``."""
    return f"{band.capitalize()} risk"


def posture_risk(
    critical: int, high: int, medium: int, low: int
) -> tuple[int, str, str]:
    """``(score, grade, label)`` from severity counts: ``(14, "A", "Low risk")``
    for seven lows."""
    score = posture_score(critical, high, medium, low)
    grade, band = posture_grade(score)
    return score, grade, posture_label(band)


__all__ = [
    "POSTURE_CAPS",
    "POSTURE_FLOORS",
    "POSTURE_GRADES",
    "POSTURE_MULTIPLIER",
    "POSTURE_WEIGHTS",
    "posture_grade",
    "posture_label",
    "posture_risk",
    "posture_score",
    "posture_weighted",
]
