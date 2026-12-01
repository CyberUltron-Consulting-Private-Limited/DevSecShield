"""Pre-staging QA 3 (``qa/local3/report.md``, 1 Dec 2026): the population reconciliation closes, deleted and failed
sources are shown honestly.

A-09 / M4: the register step subtracted ``estate_repeats`` (view rows the estate folds into one asset) but never added
the view rows the estate keeps APART (one certificate two AWS roles read: the view counts it once by its resource, the
register keeps one row per source because it cannot correlate it), so the chain said "Unexplained difference +1".
Q1-01: a deleted source's assets stayed in the register's total (and graded the run) until a later run settled them.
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
from support.qa3_team import NOW, TEAM, QA3Team  # noqa: E402

from backend.utilities.cbom_sources import q0register  # noqa: E402,F401  (registers the register hook)
from backend.utilities.cbom_sources import reconciliation as RECON  # noqa: E402
from backend.utilities.cbom_sources import risk_register as RR  # noqa: E402
from backend.utilities.dashboard.cbom_team_rollup import load_team_cbom_view  # noqa: E402

AT = NOW.replace(tzinfo=dt.timezone.utc)


@pytest.fixture(scope="module")
def qa3(tmp_path_factory):
    team = QA3Team(tmp_path_factory.mktemp("qa3") / "qa3.db")
    yield team
    team.engine.dispose()


def _chain(team: QA3Team):
    view = load_team_cbom_view(team.engine, TEAM, now=AT)
    with Session(team.engine) as s:
        view.register = {"summary": RR.summary(s, TEAM, NOW)}
    pop = RECON.from_view(view)
    return view, pop, RECON.lines(pop)


def test_a09_the_chain_closes_with_two_aws_roles_a_deleted_source_a_partial_and_a_failed_run(qa3):
    _view, pop, lines = _chain(qa3)
    text = " ".join(lines)
    assert "Unexplained" not in text, text
    r = RECON.register_numbers(pop.register)
    # every term of the register step, each counted on its own
    expected = (pop.occurrences - pop.code_occurrences - pop.removed_counted - pop.estate_repeats + pop.estate_splits
                + r["not_present"] + r["present_removed"])
    assert r["total"] == expected
    # the rds-ca certificate both roles read: one view occurrence, two register rows (not correlated)
    assert pop.estate_splits >= 1
    assert "register keeps apart" in text


def test_a09_dedup_counts_names_the_estate_splits_of_the_two_role_capture():
    from support import two_aws_roles as AWS2

    from backend.utilities.cbom_sources import collections_view as CV

    rows, _colls = AWS2.build()
    resolution = CV.resolve([], rows)
    counts = CV.dedup_counts(rows, resolution)
    kept = [r for r in resolution.sources_rows if not CV.is_deleted_source(r.collection)]
    from backend.utilities.cbom_sources import asset_keys as AK

    keys = AK.correlate(rows)
    distinct = {k if isinstance(k, str) else ("nc", r.collection.source_ref, r.asset_key) for r, k in zip(rows, keys)}
    # the register's distinct assets over every current row = kept view rows - folds + splits, exactly
    assert len(distinct) == len(kept) - counts["estate_repeats"] + counts["estate_splits"]


def test_q1_01_a_deleted_source_s_assets_leave_the_register_total_at_once(qa3):
    with Session(qa3.engine) as s:
        summary = RR.summary(s, TEAM, NOW)
    # the legacy DMZ endpoint only the deleted source read: removed from scope now, not "kept until a run settles it"
    assert summary["removed_from_scope"]["total"] == 1
    assert summary["present_removed_sources"] == 0
    _view, pop, lines = _chain(qa3)
    text = " ".join(lines)
    assert "Not counted: 1 asset only deleted sources read" in text
    assert "a deleted source read last" not in text
    assert pop.sources_occurrences - pop.estate_repeats + pop.estate_splits == summary["total"]
