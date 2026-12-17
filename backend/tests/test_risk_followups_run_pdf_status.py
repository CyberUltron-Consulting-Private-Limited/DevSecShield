"""Review 6112258694 of #505, minor 1: the run PDF headline follows the run's status (Rule P).

A partial run whose collected assets were clean printed "0 · Low risk · A" in its PDF while its list row and its
results card said "incomplete"; running and failed runs printed a score beside the row's "—". For every run status
and three inventories, the PDF headline, the list row and the results card give one answer."""
from __future__ import annotations

import datetime as dt
import re
from types import SimpleNamespace

import pytest

STATUSES = ("queued", "running", "done", "partial", "failed", "cancelled")
CASES = {  # label: (severity counts, assets)
    "1-critical": ({"critical": 1, "high": 0, "medium": 0, "low": 0}, 3),
    "3-clean": ({"critical": 0, "high": 0, "medium": 0, "low": 0}, 3),
    "no-asset": ({"critical": 0, "high": 0, "medium": 0, "low": 0}, 0),
}
KEYS = ("risk_posture_status", "risk_score", "risk_grade", "risk_label", "risk_not_assessed_reason")
AT = dt.datetime(2026, 11, 14, 9, 5, tzinfo=dt.timezone.utc)


def _run(status):
    return SimpleNamespace(id=9, status=status, created_at=AT, last_updated=AT, finished_at=AT, credits_charged_c=0,
                           credits_refunded_c=0, scan_id=None, schedule_id=None, trigger="manual")


def _row(status, severity, assets):
    """The Scans -> Table row (``run_list.run_row``) of a run with these counts."""
    from backend.utilities.cbom_sources import run_list

    findings = sum(severity.values())
    risk = {f"total_{k}": v for k, v in severity.items()}
    risk.update(total_informational=assets - findings if assets > findings else 0, total_quantum_vulnerable=0)
    counts = {"risk_data": risk, "asset_count": assets, "endpoints_probed": 0}
    jobs = {"sources": {1: {"id": 1, "name": "edge", "kind": "tls_endpoint"}}, "rows": [], "jobs_total": 1,
            "jobs_done": 1}
    return run_list.run_row(_run(status), counts, jobs, None)


def _card(status, severity, assets):
    """The results page's Risk score card (``run_results._assemble`` then ``gate_run_card``)."""
    from backend.utilities.cbom_sources import run_results as RR

    posture = {"assets": assets, "impacts": {k.capitalize(): v for k, v in severity.items()},
               "pqc_classes": {}, "pqc_readiness_pct": None, "readiness_basis": {}}
    card = RR._assemble(RR._Acc(), posture, [], [], None).dashboard["card_data"]
    return RR.gate_run_card(card, status)


def _pdf_headline(status, severity, assets):
    """The run PDF's headline card as (grade, value, words)."""
    from support.pdf_text import pdf_pages_text

    from backend.utilities.pdf.cbom_run_pdf import build_run_pdf

    raw = build_run_pdf(
        run={"id": 9, "status": status, "created_at": "2026-11-14T09:00:00Z", "finished_at": "2026-11-14T09:05:00Z",
             "last_updated": "2026-11-14T09:05:00Z"},
        sources=[{"id": 1, "name": "edge", "kind": "tls_endpoint"}],
        posture={"assets": assets, "impacts": {k.capitalize(): v for k, v in severity.items() if v}},
        heatmap={}, head={}, findings=[], vex_states={}, provenance=[], at=AT, as_of_note=None,
        findings_cap=100, export_cap=100, cbom_sha256="0" * 64)
    page = pdf_pages_text(raw)[0]
    na = re.search(r"\nRisk score\nNot assessed\n(.+?)\nTotal Issues\n", page, re.DOTALL)
    if na:
        return ("", "Not assessed", " ".join(na.group(1).split()))
    head = re.search(r"\n(\S+)\nRisk score\n(\S+)\n(.+?)\nTotal Issues\n", page, re.DOTALL)
    assert head, page[:800]
    return head.group(1), head.group(2), " ".join(head.group(3).split())


def _expected_headline(fields):
    """What the PDF must print for a row's or card's risk fields: the same answer, in the PDF's words."""
    from backend.utilities.pdf.cbom_run_pdf import RUN_HEADLINE_WORDS

    status = fields["risk_posture_status"]
    if status == "not_assessed":
        return ("", "Not assessed", fields["risk_not_assessed_reason"])
    if status in ("incomplete", "not_scored"):
        return ("—", "—", RUN_HEADLINE_WORDS[status])
    return (fields["risk_grade"], str(fields["risk_score"]), fields["risk_label"])


@pytest.mark.parametrize("case", sorted(CASES))
@pytest.mark.parametrize("status", STATUSES)
def test_the_run_pdf_headline_is_the_run_rows_and_cards_answer(status, case):
    severity, assets = CASES[case]
    row = {k: _row(status, severity, assets).get(k) for k in KEYS}
    card = {k: _card(status, severity, assets).get(k) for k in KEYS}
    assert row == card
    want = {"done": {"1-critical": "scored", "3-clean": "scored", "no-asset": "not_assessed"}.get(case),
            "partial": "incomplete"}.get(status, "not_scored")
    assert row["risk_posture_status"] == want
    headline = _pdf_headline(status, severity, assets)
    assert headline == _expected_headline(row)
    if want != "scored":  # never a grade letter or a band word beside "incomplete" or "—"
        assert headline[0] not in tuple("ABCDF") and "risk" not in headline[2].lower().split(":")[0]


def test_the_headline_words_say_why():
    from backend.utilities.pdf.cbom_run_pdf import RUN_HEADLINE_WORDS

    assert RUN_HEADLINE_WORDS["incomplete"].startswith("Incomplete run")
    assert RUN_HEADLINE_WORDS["not_scored"].startswith("Not scored")
    assert len(RUN_HEADLINE_WORDS["incomplete"]) > len("Incomplete run")  # with its reason


def test_run_risk_gate_is_the_one_status_rule():
    from backend.utilities.cbom_sources.cbom_metrics import run_risk_gate

    assert {s: run_risk_gate(s) for s in (*STATUSES, None, "")} == {
        "queued": "not_scored", "running": "not_scored", "done": None, "partial": "incomplete",
        "failed": "not_scored", "cancelled": "not_scored", None: "not_scored", "": "not_scored"}


# --------------------------------------------------------------------------- review of #512, nits (follow-up PR)

def _page_one(status, severity, assets) -> str:
    from support.pdf_text import pdf_pages_text

    from backend.utilities.pdf.cbom_run_pdf import build_run_pdf

    raw = build_run_pdf(
        run={"id": 9, "status": status, "created_at": "2026-11-14T09:00:00Z", "finished_at": "2026-11-14T09:05:00Z",
             "last_updated": "2026-11-14T09:05:00Z"},
        sources=[{"id": 1, "name": "edge", "kind": "tls_endpoint"}],
        posture={"assets": assets, "impacts": {k.capitalize(): v for k, v in severity.items() if v}},
        heatmap={}, head={}, findings=[], vex_states={}, provenance=[], at=AT, as_of_note=None,
        findings_cap=100, export_cap=100, cbom_sha256="0" * 64)
    return " ".join(pdf_pages_text(raw)[0].split())


@pytest.mark.parametrize("status", ["partial", "running", "failed"])
def test_an_unscored_run_prints_no_scoring_method_under_its_dash(status):
    """The "Risk score: 0 to 100 = 4 x (…)" method explains a number; under a "—" headline it explained nothing."""
    severity, assets = CASES["1-critical"]
    page = _page_one(status, severity, assets)
    assert "0 to 100 = 4 x" not in page
    assert "no score or grade is given" in page  # one sentence says why instead


def test_a_scored_run_still_prints_its_scoring_method():
    severity, assets = CASES["1-critical"]
    page = _page_one("done", severity, assets)
    assert "0 to 100 = 4 x" in page and "no score or grade is given" not in page


def test_the_headline_words_fit_the_kpi_row():
    """"Incomplete run: not every source was read in full, so no grade is given" wrapped over 4 lines and made the risk
    card about 25 pt taller than the KPI cards beside it; the short words fit in two, as "Critical risk" does."""
    from backend.utilities.pdf.cbom_run_pdf import RUN_HEADLINE_WORDS

    assert all(len(words) <= 26 for words in RUN_HEADLINE_WORDS.values()), RUN_HEADLINE_WORDS


# --------------------------------------------------------------------------- review 6127363316 of #516, n2

@pytest.mark.parametrize(("status", "sentence"), [
    ("queued", "The run has not finished, so no score or grade is given."),
    ("running", "The run has not finished, so no score or grade is given."),
    ("failed", "The run did not finish, so no score or grade is given."),
    ("cancelled", "The run did not finish, so no score or grade is given."),
    ("partial", "Not every source was read in full, so no score or grade is given for this run."),
])
def test_the_no_score_sentence_fits_the_runs_state(status, sentence):
    """A queued or running run "has not finished" yet; only a failed or cancelled one "did not finish"."""
    severity, assets = CASES["1-critical"]
    page = _page_one(status, severity, assets)
    assert sentence in page, page
