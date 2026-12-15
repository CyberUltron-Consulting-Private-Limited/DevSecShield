"""CVSS v3.1 base and exploit-code-maturity scoring.

The arithmetic is the equation in FIRST's CVSS v3.1 specification, section 7,
including the Appendix A ``Roundup`` that avoids binary floating-point drift.
Metric weights are Table 16 of that specification. A base score is the severity
of a vulnerability, on 0.0–10.0. It is not a risk score.

https://www.first.org/cvss/v3.1/specification-document
"""
from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

_AV = {"N": Decimal("0.85"), "A": Decimal("0.62"), "L": Decimal("0.55"), "P": Decimal("0.2")}
_AC = {"L": Decimal("0.77"), "H": Decimal("0.44")}
_PR_UNCHANGED = {"N": Decimal("0.85"), "L": Decimal("0.62"), "H": Decimal("0.27")}
_PR_CHANGED = {"N": Decimal("0.85"), "L": Decimal("0.68"), "H": Decimal("0.5")}
_UI = {"N": Decimal("0.85"), "R": Decimal("0.62")}
_CIA = {"H": Decimal("0.56"), "L": Decimal("0.22"), "N": Decimal(0)}
# Exploit Code Maturity. High and Not Defined are both 1, so a confirmed exploit
# does not raise a base score: the base score already assumes that case.
_E = {"X": Decimal(1), "H": Decimal(1), "F": Decimal("0.97"), "P": Decimal("0.94"), "U": Decimal("0.91")}

_BASE_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_BASE_VALUES = {
    "AV": set(_AV), "AC": set(_AC), "PR": set(_PR_UNCHANGED), "UI": set(_UI),
    "S": {"U", "C"}, "C": set(_CIA), "I": set(_CIA), "A": set(_CIA),
}


class CvssError(ValueError):
    """The vector is not a CVSS v3.0 or v3.1 base vector."""


def roundup(value: Decimal) -> Decimal:
    """Appendix A: smallest one-decimal value greater than or equal to ``value``."""
    scaled = (value * Decimal(100000)).quantize(Decimal(1), rounding=ROUND_HALF_UP)
    scaled_i = int(scaled)
    if scaled_i % 10000 == 0:
        return Decimal(scaled_i) / Decimal(100000)
    return Decimal(scaled_i // 10000 + 1) / Decimal(10)


def rating_of(score: float) -> str:
    """Table 14 qualitative scale. ``None`` is only 0.0."""
    if score <= 0:
        return "None"
    if score <= 3.9:
        return "Low"
    if score <= 6.9:
        return "Medium"
    if score <= 8.9:
        return "High"
    return "Critical"


def parse_vector(vector: str) -> dict[str, str]:
    """Base metrics from a v3.0 or v3.1 vector. Metric order does not matter.

    Temporal and environmental metrics are accepted and ignored except ``E``
    (Exploit Code Maturity), which the caller may apply separately. A v2 vector
    and a v4 vector raise ``CvssError``.
    """
    text = (vector or "").strip()
    if text.upper().startswith("CVSS:3.0/") or text.upper().startswith("CVSS:3.1/"):
        body = text.split("/", 1)[1]
        version = "3.0" if text.upper().startswith("CVSS:3.0/") else "3.1"
    else:
        raise CvssError("not a CVSS v3.0 or v3.1 vector")
    found: dict[str, str] = {}
    exploit: str | None = None
    for part in body.split("/"):
        if ":" not in part:
            raise CvssError("malformed metric")
        name, value = part.split(":", 1)
        name, value = name.strip().upper(), value.strip().upper()
        if name in found or (name == "E" and exploit is not None):
            raise CvssError("repeated metric")
        if name == "E":
            if value not in _E:
                raise CvssError("bad exploit code maturity")
            exploit = value
            continue
        if name not in _BASE_VALUES:
            continue  # RL, RC, and environmental metrics are not scored here
        if value not in _BASE_VALUES[name]:
            raise CvssError(f"bad value for {name}")
        found[name] = value
    missing = [name for name in _BASE_ORDER if name not in found]
    if missing:
        raise CvssError("missing base metrics: " + ",".join(missing))
    found["version"] = version
    if exploit is not None:
        found["E"] = exploit
    return found


def base_score(metrics: dict[str, str]) -> float:
    """The CVSS v3.1 base score for a parsed metric set. One decimal."""
    scope_changed = metrics["S"] == "C"
    av = _AV[metrics["AV"]]
    ac = _AC[metrics["AC"]]
    pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
    ui = _UI[metrics["UI"]]
    c, i, a = _CIA[metrics["C"]], _CIA[metrics["I"]], _CIA[metrics["A"]]
    iss = Decimal(1) - (Decimal(1) - c) * (Decimal(1) - i) * (Decimal(1) - a)
    if scope_changed:
        # The 15 is an exponent (specification section 7.1), not a footnote.
        impact = Decimal("7.52") * (iss - Decimal("0.029")) - Decimal("3.25") * (iss - Decimal("0.02")) ** 15
    else:
        impact = Decimal("6.42") * iss
    if impact <= 0:
        return 0.0
    exploitability = Decimal("8.22") * av * ac * pr * ui
    if scope_changed:
        raw = Decimal("1.08") * (impact + exploitability)
    else:
        raw = impact + exploitability
    if raw > 10:
        raw = Decimal(10)
    return float(roundup(raw))


def temporal_score(base: float, exploit_maturity: str) -> float:
    """Base score with Exploit Code Maturity only. Remediation and report confidence stay Not Defined (weight 1)."""
    weight = _E[exploit_maturity]
    return float(roundup(Decimal(str(base)) * weight))


def vector_string(metrics: dict[str, str], *, exploit_maturity: str | None = None) -> str:
    """Canonical v3.1 vector. The version label is 3.1 because the score uses the v3.1 equation.

    v3.0 and v3.1 use the same base equation. A v3.0 vector is rescored with that
    equation and labeled 3.1 so the label matches the arithmetic.
    """
    parts = [f"{name}:{metrics[name]}" for name in _BASE_ORDER]
    if exploit_maturity and exploit_maturity != "X":
        parts.append(f"E:{exploit_maturity}")
    return "CVSS:3.1/" + "/".join(parts)


def score_vector(vector: str, *, exploit_maturity: str | None = None) -> dict[str, object]:
    """Score a vector. ``exploit_maturity`` overrides an ``E`` metric on the vector."""
    metrics = parse_vector(vector)
    base = base_score(metrics)
    chosen = exploit_maturity or metrics.get("E")
    if chosen and chosen != "X":
        score = temporal_score(base, chosen)
        shown = vector_string(metrics, exploit_maturity=chosen)
    else:
        score = base
        shown = vector_string(metrics)
        chosen = None
    return {
        "score": score,
        "base_score": base,
        "rating": rating_of(score),
        "vector": shown,
        "version": "3.1",
        "exploit_maturity": "High" if chosen == "H" else None,
        "exploit_code": chosen,
    }
