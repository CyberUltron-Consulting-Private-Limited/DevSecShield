"""Staging QA round 4, lane q1 (``qa/stg4/q1/report.md``, 4 Dec 2026, build e7a48e079).

R3-01: the population reconciliation printed "Unexplained difference +11" (team 1) and "+6" (team 2) on the dashboard
and in D1 / D12 / D13 / D14. The view folds one asset two sources read (``resource_identity``: a host key, a setting,
an IdP signing key at one target and location) while the register keys such a row per source (``estate._linkless``),
and ``dedup_counts``' ``estate_splits`` only looked at certificates, endpoints and cloud ids. The fixture
(``support.stg4_team2``) rebuilds team 2's per-source shape.
N4-02: the register list, its total and its CSV held the rows only deleted sources read (2080 rows vs 1707 total).
N4-01: the run's "Quantum vulnerable" card counted distinct assets, the list row, the chip and ?quantum=true rows.
N4-03 / N4-04 / N4-05: one finding with two unlabelled scores; the run PDF's "worst none" beside Medium findings and
its orphaned "Top risks" heading; no word on the two scales (Q-grade and impact).
R3-08: a source name in an Indian script was refused; D14 prints it as D1 / D12 / D13 do.
"""
from __future__ import annotations

import collections
import csv
import datetime as dt
import io
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest  # noqa: E402
from sqlmodel import Session  # noqa: E402
from support import stg4_team2 as T2  # noqa: E402
from support.qa3_team import NOW, TEAM, QA3Team  # noqa: E402
from test_cbom_sources_api import api, world  # noqa: E402,F401  (the API fixtures)

from backend.utilities.cbom_sources import q0register  # noqa: E402,F401  (registers the register hook)
from backend.utilities.cbom_sources import reconciliation as RECON  # noqa: E402
from backend.utilities.cbom_sources import risk_register as RR  # noqa: E402
from backend.utilities.dashboard.cbom_team_rollup import current_collections, load_team_cbom_view  # noqa: E402

AT = NOW.replace(tzinfo=dt.timezone.utc)
SLUGS = ("scope-baseline-register", "quantum-risk-register", "pqc-migration-roadmap", "board-executive-report")


def _doc(view, slug: str) -> str:
    from test_cbom_deliverable_pqc_roadmap import pdf_full_text

    from backend.utilities.pdf.cbom_deliverables import DELIVERABLES

    return " ".join(pdf_full_text(DELIVERABLES[slug].build(view)).split())


# ----------------------------------------------------------------------------- R3-01
@pytest.fixture(scope="module")
def team2(tmp_path_factory):
    team = QA3Team(tmp_path_factory.mktemp("stg4t2") / "t2.db", runs=())
    T2.build(team)
    yield team
    team.engine.dispose()


@pytest.fixture(scope="module")
def team2_view(team2):
    view = load_team_cbom_view(team2.engine, TEAM, now=AT)  # loads the register report (D12 prints it)
    assert isinstance((view.register or {}).get("summary"), dict)
    return view


def test_r3_01_the_fixture_has_team_2_s_per_source_differences(team2, team2_view):
    """Register rows minus view occurrences per source: the view keeps tier2's and oidc's observation of what tier1
    and saml also read; the register keeps one row per source. The endpoint lab-mysql and lab-k8s-tier1 both read is
    one estate asset both ways, only its source moves (staging: saml -2 / mysql -2 shapes)."""
    labels = {c.key: c.label for c in current_collections(team2_view)}
    view_counts = collections.Counter(labels[a.source_key] for a in team2_view.assets
                                      if a.current and a.source_key in labels)
    with Session(team2.engine) as s:
        items = RR.list_register(s, TEAM, {}, after=None, limit=1000)["items"]
    register_counts = collections.Counter(i["source_name"] for i in items)
    deltas = {k: register_counts[k] - view_counts[k] for k in set(register_counts) | set(view_counts)}
    assert {k: v for k, v in deltas.items() if v} == {k: v for k, v in T2.EXPECTED_DELTAS.items() if v}, deltas
    assert sum(deltas.values()) == T2.FOLDS_KEPT_APART


def test_r3_01_every_cross_source_fold_the_register_keeps_apart_is_a_split(team2_view):
    pop = RECON.from_view(team2_view)
    assert pop.cross_source == T2.FOLDS_KEPT_APART + 1  # + the endpoint, one estate asset both ways
    assert pop.estate_splits == T2.FOLDS_KEPT_APART, team2_view.cross_scope  # was 2: the signing keys' cloud-like URL
    assert pop.estate_repeats == 0
    text = " ".join(RECON.lines(pop))
    assert "Unexplained" not in text, text
    r = RECON.register_numbers(pop.register)
    assert r["total"] == (pop.occurrences - pop.code_occurrences - pop.removed_counted - pop.estate_repeats
                          + pop.estate_splits + r["not_present"] - pop.held_not_read + r["present_removed"])
    assert f"plus {T2.FOLDS_KEPT_APART} register assets the register keeps apart" in text
    assert "a host key, key or setting read at the same target" in text


def test_r3_01_dedup_counts_equal_the_estate_keys_over_every_current_row(team2):
    """The splits are counted from the estate's own keys: kept view rows - repeats + splits = distinct estate assets
    over EVERY current row, any type (an uncorrelatable row is its own asset per source)."""
    from backend.utilities.cbom_sources import asset_keys as AK
    from backend.utilities.cbom_sources import collections_view as CV

    with Session(team2.engine) as s:
        result = CV.load_sources_result(s, TEAM, AT)
    rows = [r for r in result.rows if not CV.is_deleted_source(r.collection)]
    resolution = CV.resolve([], rows)
    counts = CV.dedup_counts(rows, resolution)
    kept = [r for r in resolution.sources_rows if not CV.is_deleted_source(r.collection)]
    keys = AK.correlate(rows)
    distinct = {k if isinstance(k, str) else ("nc", r.collection.source_ref, r.asset_key) for r, k in zip(rows, keys)}
    assert len(distinct) == len(kept) - counts["estate_repeats"] + counts["estate_splits"]
    with Session(team2.engine) as s:
        assert len(distinct) == RR.summary(s, TEAM, NOW)["total"]


def test_r3_01_parity_dashboard_d1_d12_d13_d14_one_block_no_unexplained(team2, team2_view, monkeypatch):
    from backend.utilities.cbom_sources.collections_view import load_sources_result
    from backend.utilities.dashboard import scan_list

    monkeypatch.setattr(scan_list, "get_findings_for_scan_id", lambda **_kw: [])
    with Session(team2.engine) as s:
        board = scan_list.generate_cbom_dashboard_data([], load_sources_result(s, TEAM, AT), team_id=TEAM,
                                                       register_summary=RR.summary(s, TEAM, NOW), now=AT)
    dash = {step["key"]: step["text"].split(". ", 1)[1] for step in board["population"]["steps"]}
    assert not any("Unexplained" in t for t in dash.values()), dash
    doc = {s["key"]: s["text"].split(". ", 1)[1] for s in RECON.steps(RECON.from_view(team2_view))}
    for key in ("run_assets", "occurrences", "register", "classes"):
        assert dash[key] == doc[key], key
    for slug in SLUGS:
        text = _doc(team2_view, slug)
        assert "Unexplained" not in text, slug
        # the register step, as the dashboard prints it, in every document
        assert " ".join(dash["register"].split()) in text, slug


def test_r3_01_the_stg3_shape_still_closes(tmp_path):
    """#547's shape (two AWS roles, a deleted source, a partial and a failed run, two relapsed sources) still closes
    with the splits counted over every row."""
    from support.qa3_team import STG3_RUNS

    team = QA3Team(tmp_path / "stg3.db", runs=STG3_RUNS)
    view = load_team_cbom_view(team.engine, TEAM, now=AT)
    assert "Unexplained" not in " ".join(RECON.lines(RECON.from_view(view)))
    team.engine.dispose()


# ----------------------------------------------------------------------------- N4-02
@pytest.fixture(scope="module")
def qa3(tmp_path_factory):
    team = QA3Team(tmp_path_factory.mktemp("stg4qa3") / "qa3.db")  # the legacy DMZ source is deleted
    yield team
    team.engine.dispose()


def _csv(team: QA3Team, filters: dict) -> list[dict]:
    body = b"".join(RR.csv_rows(team.engine, TEAM, filters, now=NOW)).decode("utf-8-sig")
    return list(csv.DictReader(io.StringIO(body)))


def test_n4_02_list_total_and_csv_hold_the_register_population_by_default(qa3):
    with Session(qa3.engine) as s:
        summary = RR.summary(s, TEAM, NOW)
        page = RR.list_register(s, TEAM, {}, after=None, limit=1000)
        removed = RR.removed_from_scope(s, TEAM, items=50)
    assert removed["total"] == 1  # the staging shape: rows only a deleted source read
    assert page["total"] == len(page["items"]) == summary["total"]
    gone = {i["item_key"] for i in removed["items"]}
    assert not gone & {i["item_key"] for i in page["items"]}
    assert not any(i["removed_from_scope"] for i in page["items"])
    rows = _csv(qa3, {})
    assert len(rows) == summary["total"]
    grades = collections.Counter(r["q_grade"] or "none" for r in rows)
    assert {g: n for g, n in summary["q_grades"].items() if n} == dict(grades)  # CSV grade tallies = D12 = UI
    assert all(r["removed_from_scope"] == "False" for r in rows)


def test_n4_02_removed_rows_only_behind_the_scope_filter_with_the_deleted_source_named(qa3):
    import sqlalchemy as sa

    with qa3.engine.begin() as conn:  # as the scheduler's re-grade writes it once the source row is gone (R3-06)
        conn.execute(sa.text("UPDATE cbomriskregister SET source_name = NULL WHERE source_name = 'Legacy DMZ appliance'"))
    with Session(qa3.engine) as s:
        summary = RR.summary(s, TEAM, NOW)
        only = RR.list_register(s, TEAM, {"scope": "removed"}, after=None, limit=1000)
        both = RR.list_register(s, TEAM, {"scope": "all"}, after=None, limit=1000)
        item = RR.get_item(s, TEAM, only["items"][0]["item_key"])
    assert only["total"] == len(only["items"]) == summary["removed_from_scope"]["total"] == 1
    assert only["items"][0]["removed_from_scope"] is True
    assert only["items"][0]["source_name"] == "Legacy DMZ appliance"  # as D12 section G
    assert both["total"] == len(both["items"]) == summary["total"] + 1
    assert sum(i["removed_from_scope"] for i in both["items"]) == 1
    assert item["item"]["removed_from_scope"] is True and item["item"]["source_name"] == "Legacy DMZ appliance"
    rows = _csv(qa3, {"scope": "removed"})
    assert len(rows) == 1 and rows[0]["removed_from_scope"] == "True" and rows[0]["source_name"] == "Legacy DMZ appliance"
    # a summary-dimension filter (the summary table path) leaves them out too
    with Session(qa3.engine) as s:
        for grade, n in summary["q_grades"].items():
            assert RR.list_register(s, TEAM, {"grade": grade}, after=None, limit=1000)["total"] == n, grade


def test_n4_02_d12_lists_every_current_row_and_no_removed_one(qa3):
    with Session(qa3.engine) as s:
        report = RR.report(s, TEAM, NOW)
    assert report["assets_total"] == report["summary"]["total"] == len(report["assets"])
    assert not any(a["removed_from_scope"] for a in report["assets"])


def test_n4_02_the_routes_take_the_scope(qa3):
    from fastapi.testclient import TestClient

    pytest.importorskip("httpx")
    from fastapi import FastAPI

    from backend.routers import cbom_register as ROUTE

    app = FastAPI()
    app.include_router(ROUTE.router)

    async def fake_authorize(team_id, _auth):
        return qa3.engine, None

    original = ROUTE.authorize
    ROUTE.authorize = fake_authorize
    try:
        app.dependency_overrides = {}
        for dep in list(ROUTE.router.routes):
            for d in getattr(dep, "dependencies", []) or []:
                app.dependency_overrides[d.dependency] = lambda: None
        client = TestClient(app)
        listed = client.get(f"/{TEAM}/cbom/register", params={"limit": RR.LIMIT_MAX}).json()
        removed = client.get(f"/{TEAM}/cbom/register", params={"scope": "removed"}).json()
        bad = client.get(f"/{TEAM}/cbom/register", params={"scope": "deleted"})
        csv_removed = client.get(f"/{TEAM}/cbom/register.csv", params={"scope": "removed"})
    finally:
        ROUTE.authorize = original
    with Session(qa3.engine) as s:
        summary = RR.summary(s, TEAM, NOW)
    assert listed["total"] == len(listed["items"]) == summary["total"]
    assert removed["total"] == 1 and removed["items"][0]["removed_from_scope"] is True
    assert bad.status_code in (400, 422)  # CbomRoute answers a validation error 400
    assert csv_removed.status_code == 200
    assert "quantum-risk-register-removed-team" in csv_removed.headers["content-disposition"]


# ----------------------------------------------------------------------------- N4-01 / N4-03 / N4-04
@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    from test_cbom_stg3_q1 import IDP, _jwks_key, _sql_server_run

    team = QA3Team(tmp_path_factory.mktemp("stg4runs") / "runs.db", runs=())
    team.run("sql", "done", _sql_server_run())  # one RSA certificate in master and in msdb: 2 rows, 1 distinct
    team.run("oidc", "done", [("qa3-q1-oidc-google", "idp", "success", "ok", [IDP, _jwks_key("943a"), _jwks_key("9e7b")],
                               None)])
    yield team
    team.engine.dispose()


def test_n4_01_the_quantum_card_counts_rows_as_the_row_the_chip_and_the_filter(runs):
    from test_cbom_stg3_q1 import _surfaces

    from backend.new_models import CbomCollectionRun
    from backend.utilities.cbom_sources import run_assets as RA

    got = _surfaces(runs, "sql")
    posture, card, row, listed = got["posture_route"], got["card"], got["row"], got["list"]
    with Session(runs.engine) as s:
        run = s.get(CbomCollectionRun, runs.runs["sql"])
        filtered = RA.list_run_assets(s, team_id=TEAM, run=run, params={"page_size": 200, "quantum": True})
    distinct = posture["pqc_classes"]["quantum-vulnerable"]
    assert distinct == 2  # the staging shape: one certificate at two places (and the endpoint)
    card_qv = card["total_quantum_vulnerable"]
    assert card_qv == row["risk_data"]["total_quantum_vulnerable"] == listed["facets"]["quantum_vulnerable"] \
        == filtered["total"] == 3, (card_qv, row["risk_data"], listed["facets"], filtered["total"])
    assert card["total_crypto_assets"] == posture["asset_rows"]  # the same basis as "Crypto assets"
    assert card["distinct_quantum_vulnerable"] == distinct  # the readiness basis, named beside it
    assert posture["quantum_vulnerable_rows"] == 3
    # the readiness and its chart keep the distinct basis
    assert got["results"]["dashboard"]["quantum_readiness"]["quantum_vulnerable"] == distinct


def test_n4_01_the_run_pdf_prints_the_rows_with_the_distinct_count():
    from backend.utilities.pdf.cbom_run_pdf import _quantum_text

    assert _quantum_text({"pqc_classes": {"quantum-vulnerable": 9}, "quantum_vulnerable_rows": 29}) \
        .startswith("29 (9 distinct")
    assert _quantum_text({"pqc_classes": {"quantum-vulnerable": 2}, "quantum_vulnerable_rows": 2}) == "2"
    assert _quantum_text({"pqc_classes": {"quantum-vulnerable": 2}}) == "2"  # an older posture


def test_n4_04_the_heatmap_worst_counts_the_quantum_medium_findings(runs):
    from backend.utilities.cbom_sources import heatmap as HM
    from backend.utilities.cbom_sources import run_quantum as RQ

    RQ.clear_cache()
    with Session(runs.engine) as s:
        hm = HM.run_heatmap(s, TEAM, runs.runs["oidc"])
    rsa = [c for c in hm["cells"] if c["row"] == "RSA"]
    assert rsa and all(c["worst"] == "Medium" for c in rsa), rsa  # was "none" beside two Medium findings
    assert sum(c["by_impact"]["Medium"] for c in rsa) == 2


def test_n4_03_n4_04_the_run_pdf_labels_priority_and_keeps_top_risks_with_its_table():
    from reportlab.platypus import CondPageBreak

    from backend.utilities.pdf import cbom_run_pdf as RP

    assert "Priority = impact weight" in RP.PRIORITY_FORMULA and "not the asset's 0-10 risk score" in RP.PRIORITY_FORMULA
    pdf = _minimal_run_pdf(RP)
    from test_cbom_deliverable_pqc_roadmap import pdf_full_text

    text = " ".join(pdf_full_text(pdf).split())
    assert "PRIORITY SEVERITY ASSET" in text.upper()
    assert "SCORE SEVERITY" not in text.upper()
    assert "Priority = impact weight" in text and "not the asset's 0-10 risk score" in text
    assert "RSA 2 (worst Medium)" in text
    assert isinstance(CondPageBreak(RP.TOP_RISKS_KEEP), CondPageBreak) and RP.TOP_RISKS_KEEP >= 1.5 * 72


def _minimal_run_pdf(RP) -> bytes:
    run = {"id": 65, "status": "done", "created_at": "2026-12-04T15:44:12Z", "finished_at": "2026-12-04T15:44:15Z",
           "last_updated": "2026-12-04T15:44:15Z"}
    risk = {"id": 1, "type": "signing_key", "name": "k1", "location": "https://idp.example.com/jwks#k1",
            "impact": "Medium", "criticality": "high", "exposure": "internet", "score": 9.0,
            "finding": "Quantum-vulnerable public-key algorithm"}
    posture = {"assets": 3, "asset_rows": 3, "impacts": {"Medium": 2}, "pqc_readiness_pct": 0.0,
               "pqc_classes": {"quantum-vulnerable": 2, "not-applicable": 1}, "quantum_vulnerable_rows": 2,
               "top_risks": [risk, {**risk, "id": 2, "name": "k2"}], "exposure": {"internet": 3}, "mosca": {}}
    heatmap = {"rows": ["RSA", "Other"], "columns": ["idp"],
               "cells": [{"row": "RSA", "column": "idp", "count": 2, "worst": "Medium"},
                         {"row": "Other", "column": "idp", "count": 1, "worst": "none"}], "certificates": []}
    return RP.build_run_pdf(run=run, sources=[{"name": "idp"}], posture=posture, heatmap=heatmap,
                            head={"metadata": {"properties": []}}, findings=[], vex_states={}, provenance=[],
                            at=dt.datetime(2026, 12, 4, 15, 44), as_of_note=None, findings_cap=100, export_cap=1000,
                            cbom_sha256="0" * 64)


# ----------------------------------------------------------------------------- R3-08
_NAMES = __import__("json").loads((_REPO_ROOT / "contracts" / "cbom" / "source_names.json").read_text("utf-8"))


@pytest.mark.parametrize("case", _NAMES["cases"], ids=[c["why"] for c in _NAMES["cases"]])
def test_r3_08_m3_every_contract_case_is_decided_as_the_frontend_decides_it(case):
    """PR #558 review M3: the reviewer's 29 probes and ours (contracts/cbom/source_names.json, which the frontend's
    sourceName.test.ts reads too): invisible names, variation selectors, a joiner between Latin letters, Zalgo stacks
    are refused; Indic, Persian ZWNJ and Bengali ZWJ names are kept."""
    from pydantic import ValidationError

    from backend.utilities.cbom_sources.common import source_name
    from backend.utilities.cbom_sources.schemas import SourceCreate, SourceUpdate

    assert (source_name(case["name"]) is not None) == case["ok"]  # the rule, as sourceName.ts's isSourceName
    if case["name"] != case["name"].strip():
        return  # the request schema strips spaces first (str_strip_whitespace), as the forms trim
    if case["ok"]:
        assert SourceCreate(kind="idp", name=case["name"], config={}).name == __import__("unicodedata").normalize(
            "NFC", case["name"]).strip()
        assert SourceUpdate(name=case["name"]).name is not None
    else:
        with pytest.raises(ValidationError):
            SourceCreate(kind="idp", name=case["name"], config={})
        with pytest.raises(ValidationError):
            SourceUpdate(name=case["name"])


def test_r3_08_m3_the_backend_constants_equal_the_contract():
    from backend.utilities.cbom_sources import common as C

    assert C.SOURCE_NAME_MAX == _NAMES["max_length"] and C.SOURCE_NAME_MARKS == _NAMES["max_marks_per_base"]
    assert [list(r) for r in C._DEFAULT_IGNORABLE] == _NAMES["default_ignorable"]
    assert [list(r) for r in C._JOINER_SCRIPTS] == _NAMES["joiner_scripts"]
    # every contract case for the reviewer's list is there (29 probes of qa/558/r3-08-backend-names.txt)
    assert len(_NAMES["cases"]) >= 29 + 20


def test_r3_08_m2_a_name_whose_lower_case_outgrows_the_column_is_refused():
    """PR #558 review M2: 64 characters with "İ" lower to 65 (name_lower is VARCHAR(64)): refused before the flush."""
    from backend.utilities.cbom_sources.common import source_name

    name = ("İstanbul payments primary data centre linux fleet tier one abcdefghij")[:64]
    assert len(name) == 64 and len(name.lower()) == 65
    assert source_name(name) is None
    assert source_name(name[:63]) == name[:63]  # lower case 64: kept


def test_r3_08_a_name_is_nfc_composed():
    from backend.utilities.cbom_sources.common import source_name

    assert source_name("Café") == "Café"


def test_r3_08_d14_prints_an_indic_source_name_as_d1_d12_d13(tmp_path):
    from test_cbom_sources_as_results import TLS

    name = "भुगतान-கட்டண"  # no space: the check squashes whitespace
    team = QA3Team(tmp_path / "indic.db", runs=())
    team.run("indic", "done", [(name, "linux_servers", "success", "ok", [TLS], None)])
    view = load_team_cbom_view(team.engine, TEAM, now=AT)
    for slug in SLUGS:  # poppler, code point for code point (test_pdf_body_scripts); pypdf drops shaped runs
        assert name in _poppler(view, slug), slug
    team.engine.dispose()


def _poppler(view, slug: str) -> str:
    import shutil
    import subprocess

    from backend.utilities.pdf.cbom_deliverables import DELIVERABLES

    if shutil.which("pdftotext") is None:
        pytest.skip("pdftotext (poppler-utils) not installed")
    raw = DELIVERABLES[slug].build(view)
    out = subprocess.run(["pdftotext", "-enc", "UTF-8", "-", "-"], input=raw, capture_output=True, check=True,
                         timeout=120).stdout.decode("utf-8")
    return "".join(out.split())


# ----------------------------------------------------------------------------- PR #558 review M2: no 500 on a long value
def _flush_raises_like_postgres(monkeypatch):
    """SQLite does not enforce VARCHAR(n); PostgreSQL raises DataError (StringDataRightTruncation) at the flush. This
    makes the flush do what PostgreSQL does for a source whose ``name_lower`` is longer than 64."""
    from sqlalchemy.exc import DataError
    from sqlalchemy.orm import Session as OrmSession

    from backend.new_models import CbomCollectionSource

    real = OrmSession.flush

    def flush(self, *args, **kwargs):
        for obj in [*self.new, *self.dirty]:
            if isinstance(obj, CbomCollectionSource) and len(obj.name_lower or "") > 64:
                raise DataError("INSERT", {}, Exception("value too long for type character varying(64)"))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(OrmSession, "flush", flush)


def test_m2_create_and_update_answer_422_when_a_value_outgrows_its_column(api, world, monkeypatch):  # noqa: F811
    from test_cbom_sources_api import enroll_node, linux_body

    from backend.utilities.cbom_sources import schemas as S

    node_id, _tok, _ = enroll_node(api)
    made = api("POST", "/1/cbom/sources/items", json=linux_body(name="lab-linux", node_id=node_id))
    assert made.status_code == 201, made.text
    long_name = "İ" + "a" * 63
    # the validator refuses it (M2) ...
    assert api("POST", "/1/cbom/sources/items", json=linux_body(name=long_name, node_id=node_id)).status_code in (400, 422)
    # ... and a length edge the validator does not know is still no 500: the routes answer DataError with a 422
    monkeypatch.setattr(S, "source_name", lambda v: v)
    _flush_raises_like_postgres(monkeypatch)
    created = api("POST", "/1/cbom/sources/items", json=linux_body(name=long_name, node_id=node_id))
    assert created.status_code == 422, created.text
    renamed = api("PATCH", f"/1/cbom/sources/items/{made.json()['source']['id']}", json={"name": long_name})
    assert renamed.status_code == 422, renamed.text
    assert "longer than this field can hold" in renamed.json()["detail"]


# ----------------------------------------------------------------------------- PR #558 review M1: the total's cost
def test_m1_every_filter_s_total_equals_its_rows_in_each_scope(qa3):
    with Session(qa3.engine) as s:
        rows = RR.list_register(s, TEAM, {"scope": "all"}, after=None, limit=1000)["items"]
        gone = {r["item_key"] for r in rows if r["removed_from_scope"]}
        assert gone  # the deleted legacy DMZ source's asset
        probes = [{}, {"type": rows[0]["asset_type"]}, {"source": rows[0]["source_ref"]}, {"kind": "asset"},
                  {"exposure": rows[0]["exposure"]}, {"family": rows[0]["family"]}, {"presence": "present"},
                  {"grade": "none"}]
        for f in probes:
            for scope in ("current", "removed", "all"):
                page = RR.list_register(s, TEAM, {**f, "scope": scope}, after=None, limit=1000)
                assert page["total"] == len(page["items"]), (f, scope)


def test_m1_the_removed_tally_is_read_once_per_register_state_not_per_row(qa3):
    """The default list's total subtracts a cached grouped tally: a second load reads no count over the removed
    condition; a change of state (a deleted source) reads it again and the totals follow."""
    from sqlalchemy import event

    seen: list[str] = []

    def spy(_conn, _cur, statement, *_a):
        low = statement.lower()
        # a count over the removed condition: the grouped tally, or a per-row count of it (the summary's own
        # "present_removed" count is another question and is left out)
        if "count(" in low and "cbomestateobservation" in low and "cbomriskregister.presence = ?" not in low:
            seen.append(statement)

    RR.clear_tally_cache()
    event.listen(qa3.engine, "before_cursor_execute", spy)
    try:
        with Session(qa3.engine) as s:
            first = RR.list_register(s, TEAM, {}, after=None, limit=1000)["total"]
            RR.list_register(s, TEAM, {"type": "certificate"}, after=None, limit=1000)
            RR.summary(s, TEAM, NOW)  # the summary's removed tallies come from the same read
        assert len(seen) == 1, [" ".join(x.split())[:160] for x in seen]
        seen.clear()
        with Session(qa3.engine) as s:
            assert RR.list_register(s, TEAM, {}, after=None, limit=1000)["total"] == first
        assert not seen  # cached: no per-row EXISTS count
        qa3.delete("Linux web server")  # the state moves: read again, and the total follows
        with Session(qa3.engine) as s:
            after = RR.list_register(s, TEAM, {}, after=None, limit=1000)
            summary = RR.summary(s, TEAM, NOW)
        assert seen and after["total"] == len(after["items"]) == summary["total"] < first
    finally:
        event.remove(qa3.engine, "before_cursor_execute", spy)
