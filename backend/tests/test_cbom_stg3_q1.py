"""Staging QA round 3, lane q1 (``qa/stg3/q1/report.md``, 3 Dec 2026, build 77753ffd047c).

R3-01: the population reconciliation printed "Unexplained difference -940" (team 1) and "-59" (team 2). Sources whose
latest attempt failed after an earlier success (staging: 11, among them CMDB imports with hundreds of assets) are
counted by the view from their last completed collection AND by the register as "not read": the register step added
them twice. The fixture rebuilds that shape (``support.qa3_team.STG3_RUNS``): a 300-asset CMDB source and the Linux
fleet both fail on their next attempt, beside two AWS roles over one account, a deleted source, a partial and a failed
run.
"""
from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest  # noqa: E402
from sqlmodel import Session  # noqa: E402
from support.qa3_team import CMDB_HOSTS, NOW, STG3_RUNS, TEAM, QA3Team  # noqa: E402

from backend.utilities.cbom_sources import q0register  # noqa: E402,F401  (registers the register hook)
from backend.utilities.cbom_sources import reconciliation as RECON  # noqa: E402
from backend.utilities.cbom_sources import risk_register as RR  # noqa: E402
from backend.utilities.dashboard.cbom_team_rollup import load_team_cbom_view  # noqa: E402

AT = NOW.replace(tzinfo=dt.timezone.utc)
FLEET = 3  # the Linux fleet's TLS endpoint, its certificate and its SSH host key


@pytest.fixture(scope="module")
def stg3(tmp_path_factory):
    team = QA3Team(tmp_path_factory.mktemp("stg3") / "stg3.db", runs=STG3_RUNS)
    yield team
    team.engine.dispose()


@pytest.fixture(scope="module")
def stg3_view(stg3):
    view = load_team_cbom_view(stg3.engine, TEAM, now=AT)  # loads the register report (D12 prints it)
    assert isinstance((view.register or {}).get("summary"), dict)
    return view


def _doc(view, slug: str) -> str:
    from test_cbom_deliverable_pqc_roadmap import pdf_full_text

    from backend.utilities.pdf.cbom_deliverables import DELIVERABLES

    return " ".join(pdf_full_text(DELIVERABLES[slug].build(view)).split())


# ----------------------------------------------------------------------------- R3-01
def test_r3_01_the_register_holds_the_failed_sources_assets_as_not_read(stg3, stg3_view):
    summary = stg3_view.register["summary"]
    # the staging shape: every asset of the two relapsed sources is "not read" in the register ...
    assert summary["presence"]["not_read"] >= CMDB_HOSTS + FLEET, summary["presence"]
    # ... and still counted by the view from their last completed collection (D1 prints "Last attempt")
    pop = RECON.from_view(stg3_view)
    assert pop.held_not_read == CMDB_HOSTS + FLEET


def test_r3_01_the_chain_closes_with_failed_latest_deleted_two_roles_partial_and_failed(stg3_view):
    pop = RECON.from_view(stg3_view)
    text = " ".join(RECON.lines(pop))
    assert "Unexplained" not in text, text
    r = RECON.register_numbers(pop.register)
    expected = (pop.occurrences - pop.code_occurrences - pop.removed_counted - pop.estate_repeats + pop.estate_splits
                + r["not_present"] - pop.held_not_read + r["present_removed"])
    assert r["total"] == expected
    assert (f"minus {CMDB_HOSTS + FLEET} register assets of those that the occurrences above already count "
            "(not read now because the source's latest attempt failed") in text


@pytest.mark.parametrize("slug", ["scope-baseline-register", "quantum-risk-register", "pqc-migration-roadmap",
                                  "board-executive-report"])
def test_r3_01_d1_d12_d13_d14_print_no_unexplained_difference(stg3_view, slug):
    text = _doc(stg3_view, slug)
    assert "Population reconciliation" in text or "reconciliation" in text.lower()
    assert "Unexplained" not in text, slug


def test_r3_01_the_dashboard_prints_the_documents_block(stg3, stg3_view, monkeypatch):
    from backend.utilities.cbom_sources.collections_view import load_sources_result
    from backend.utilities.dashboard import scan_list

    monkeypatch.setattr(scan_list, "get_findings_for_scan_id", lambda **_kw: [])
    with Session(stg3.engine) as s:
        board = scan_list.generate_cbom_dashboard_data([], load_sources_result(s, TEAM, AT), team_id=TEAM,
                                                       register_summary=RR.summary(s, TEAM, NOW), now=AT)
    steps = board["population"]["steps"]
    assert not any("Unexplained" in step["text"] for step in steps), [s["text"] for s in steps]
    doc = {s["key"]: s["text"] for s in RECON.steps(RECON.from_view(stg3_view))}
    dash = {s["key"]: s["text"] for s in steps}
    for key in ("run_assets", "occurrences", "register", "classes"):
        assert dash[key].split(". ", 1)[1] == doc[key].split(". ", 1)[1], key


def test_r3_01_an_empty_team_prints_no_unexplained_difference(tmp_path):
    team = QA3Team(tmp_path / "empty.db", runs=())
    view = load_team_cbom_view(team.engine, TEAM, now=AT)
    with Session(team.engine) as s:
        view.register = {"summary": RR.summary(s, TEAM, NOW)}
    assert "Unexplained" not in " ".join(RECON.lines(RECON.from_view(view)))
    team.engine.dispose()


def test_r3_01_a_source_read_again_after_its_failure_is_counted_once(tmp_path):
    """The CMDB source fails, then reads again: nothing is held "not read" any more, and the chain still closes."""
    from support.qa3_team import cmdb_assets

    team = QA3Team(tmp_path / "again.db", runs=("cmdb", "relapse"))
    team.run("again", "done", [("CMDB payments production", "linux_servers", "success", "ok", cmdb_assets(), None)])
    view = load_team_cbom_view(team.engine, TEAM, now=AT)
    with Session(team.engine) as s:
        view.register = {"summary": RR.summary(s, TEAM, NOW)}
    pop = RECON.from_view(view)
    assert pop.held_not_read == 0
    assert "Unexplained" not in " ".join(RECON.lines(pop))
    team.engine.dispose()


def test_r3_01_the_rule_names_a_failed_cancelled_or_expired_latest_attempt():
    from types import SimpleNamespace as NS

    from backend.utilities.cbom_sources.collections_view import latest_attempt_failed

    def coll(status, job=7, newer=None):
        return NS(job_id=5, newer_attempt_job_id=newer,
                  history={"last_attempt_job_id": job, "last_attempt_status": status})

    assert latest_attempt_failed(coll("failure"))
    assert latest_attempt_failed(coll("cancelled"))
    assert latest_attempt_failed(coll("expired"))
    assert not latest_attempt_failed(coll("pending"))  # still running: the estate has not moved yet
    assert not latest_attempt_failed(coll("success", job=5))  # the collection IS the latest attempt
    assert latest_attempt_failed(coll("success", job=5, newer=9))  # a newer attempt read nothing
