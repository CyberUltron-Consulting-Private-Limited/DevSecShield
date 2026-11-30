"""Review 6108374811 of #505: ONE band table, and "Not assessed" for a CBOM scan nothing could be judged on.

The band table (the engine's ``aibom/src/aibom/score/posture.py``): the grade names the worst severity found.

    Critical 70-100 F | High 50-69 D | Medium 15-49 B, C | Low 0-14 A | none 0 A
"""
from __future__ import annotations

import itertools
import math
import re
from pathlib import Path

import pytest

from backend.utilities.dashboard import risk_scale
from backend.utilities.pdf.aibom_posture import posture_risk

REPO = Path(__file__).resolve().parents[2]
BANDS = {"critical": (70, 100, {"F"}), "high": (50, 69, {"D"}), "medium": (15, 49, {"B", "C"}), "low": (0, 14, {"A"})}


def _filter_tiers() -> dict[str, tuple[float, float]]:
    """The scan lists' Risk score filter, read from the page code (``matchesRiskTier``)."""
    src = (REPO / "frontend" / "utils" / "riskPosture.ts").read_text(encoding="utf-8")
    body = re.search(r"export function matchesRiskTier\(.*?\n\}", src, re.DOTALL).group(0)
    crit = re.search(r'tier === "critical"\) return score >= (\d+)', body)
    high = re.search(r'tier === "high"\) return score >= (\d+) && score < (\d+)', body)
    med = re.search(r'tier === "medium"\) return score >= (\d+) && score < (\d+)', body)
    low = re.search(r"return score < (\d+);", body)
    assert crit and high and med and low, "matchesRiskTier changed shape; update this test"
    return {"critical": (float(crit.group(1)), math.inf), "high": (float(high.group(1)), float(high.group(2))),
            "medium": (float(med.group(1)), float(med.group(2))), "low": (-math.inf, float(low.group(1)))}


def _worst(counts: dict[str, int]) -> str:
    return next((s for s in risk_scale.SEVERITIES if counts[s]), "low")


@pytest.mark.parametrize("counts,want", [
    ({"medium": 1}, (15, "B", "Moderate risk")),  # read 8 / A "Low risk" and filed under "Low"
    ({"low": 8}, (14, "A", "Low risk")),  # read 29 / B "Moderate risk" and filed under "Medium"
    ({"low": 1000}, (14, "A", "Low risk")),
    ({"medium": 1, "low": 1}, (15, "B", "Moderate risk")),
    ({"medium": 4}, (32, "C", "Elevated risk")),
    ({"medium": 100}, (49, "C", "Elevated risk")),
    ({"high": 1}, (50, "D", "High risk")),
    ({"critical": 1}, (70, "F", "Critical risk")),
    ({}, (0, "A", "Low risk")),
])
def test_one_medium_is_not_low_and_eight_lows_are_not_medium(counts, want):
    full = {s: counts.get(s, 0) for s in risk_scale.SEVERITIES}
    assert posture_risk(full["critical"], full["high"], full["medium"], full["low"]) == want
    tiers = _filter_tiers()
    assert [t for t, (lo, hi) in tiers.items() if lo <= want[0] < hi] == [_worst(full)]


def test_the_grade_the_band_and_the_filter_name_the_worst_severity_found():
    """Every mix of counts: the score sits in the band of its worst severity, the grade is that band's, and the
    lists' filter files the scan under that severity's label and under no other."""
    tiers = _filter_tiers()
    labels = (REPO / "frontend" / "utils" / "riskPosture.ts").read_text(encoding="utf-8")
    for word in ("Critical (F, ≥70)", "High (D, 50–69)", "Medium (B–C, 15–49)", "Low (A, <15)"):
        assert word in labels  # the labels the table below is checked against
    sizes = (0, 1, 2, 7, 8, 30, 400)
    for critical, high, medium, low in itertools.product(sizes, repeat=4):
        counts = {"critical": critical, "high": high, "medium": medium, "low": low}
        score, grade, _label = posture_risk(critical, high, medium, low)
        worst = _worst(counts)
        lo, hi, grades = BANDS[worst]
        if not any(counts.values()):
            assert (score, grade) == (0, "A")
        assert lo <= score <= hi and grade in grades, (counts, score, grade)
        assert [t for t, (a, b) in tiers.items() if a <= score < b] == [worst], (counts, score)
        assert risk_scale.posture(counts)["score"] == score


def test_every_printed_copy_of_the_band_table_is_the_engines():
    from backend.utilities.pdf import aibom_posture
    from backend.utilities.pdf import cbom_deliverable_text as text
    from backend.utilities.pdf.report_branding import POSTURE_METHOD

    engine = aibom_posture.engine_posture()
    caps, floors = dict(engine.POSTURE_CAPS), dict(engine.POSTURE_FLOORS)
    assert caps == {"critical": 100, "high": 69, "medium": 49, "low": 14}
    assert floors == {"critical": 70, "high": 50, "medium": 15}
    assert {k.lower(): v for k, v in text.GRADE_CAPS.items()} == caps
    assert {k.lower(): v for k, v in text.GRADE_FLOORS.items()} == floors
    for printed in (text.GRADE_FORMULA, POSTURE_METHOD):
        assert "at most 29" not in printed and "Medium at most 49" not in printed
    tips = REPO / "frontend" / "content" / "infotips" / "text"
    told = 0
    for name in ("dast", "iac", "llm", "mcp", "sast", "sbom", "scan"):
        body = (tips / f"{name}.ts").read_text(encoding="utf-8")
        assert "Low only 29" not in body and "Medium at most 49" not in body, name
        told += body.count("any Medium 15–49, Low only 0–14.")
    assert told == 12
