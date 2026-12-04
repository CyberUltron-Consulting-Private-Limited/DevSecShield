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
import sqlalchemy as sa  # noqa: E402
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
    assert (f"the {CMDB_HOSTS + FLEET} register assets not read in their source's latest attempt (it failed) are "
            "among the occurrences above") in text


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


# ----------------------------------------------------------------------------- R3-02 / R3-03: one run, every surface
def _jwks_key(kid: str) -> dict:
    where = f"https://www.googleapis.com/oauth2/v3/certs#{kid}"
    return {"type": "signing_key", "target": "accounts.google.com", "location": where, "name": kid, "algorithm": "RSA",
            "key_size": 2048, "facts": {"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "identity": kid,
                                        "signature_alg": "RS256", "issuer": "https://accounts.google.com",
                                        "published_in": [{"document": "jwks", "location": where, "use": "signing"}]}}


IDP = {"type": "identity_provider", "target": "accounts.google.com",
       "location": "https://accounts.google.com/.well-known/openid-configuration", "name": "https://accounts.google.com",
       "protocol": "OIDC", "facts": {"kind": "oidc", "issuer": "https://accounts.google.com",
                                     "id_token_signing_alg_values_supported": ["RS256"],
                                     "jwks_uri": "https://www.googleapis.com/oauth2/v3/certs"}}


def _sql_server_run() -> list:
    """Staging run #58's shape: SQL Server read one certificate in master and in msdb (two rows, one distinct asset)
    and could not read one target (a coverage row): 50 rows / 48 distinct / 51 listed there."""
    from test_cbom_sources_as_results import CERT, TLS

    gap = {"type": "coverage", "target": "sql02", "location": "sql02:1433", "name": "SQL Server not read",
           "facts": {"reason": "auth_failed", "detail": "login failed"}}
    master = {**CERT, "target": "sql01", "location": "sql01:1433/master#cert"}
    msdb = {**CERT, "target": "sql01", "location": "sql01:1433/msdb#cert"}
    return [("SQL Server 2022", "database", "success", "partial", [TLS, master, msdb, gap], None)]


@pytest.fixture(scope="module")
def runs(tmp_path_factory):
    team = QA3Team(tmp_path_factory.mktemp("runs") / "runs.db", runs=())
    team.run("sql", "done", _sql_server_run())
    team.run("oidc", "done", [("qa3-q1-oidc-google", "idp", "success", "ok", [IDP, _jwks_key("943a"), _jwks_key("9e7b")],
                               None)])
    yield team
    team.engine.dispose()


def _surfaces(team: QA3Team, label: str) -> dict:
    from backend.new_models import CbomCollectionRun
    from backend.utilities.cbom_sources import run_assets as RA
    from backend.utilities.cbom_sources import run_deliverables as RD
    from backend.utilities.cbom_sources import run_list as RL
    from backend.utilities.cbom_sources import run_quantum as RQ
    from backend.utilities.cbom_sources import run_results as RRES
    from backend.utilities.cbom_sources.posture import run_posture

    RL.clear_cache()
    RRES.clear_cache()
    RQ.clear_cache()
    with Session(team.engine) as s:
        run = s.get(CbomCollectionRun, team.runs[label])
        posture = run_posture(s, team_id=TEAM, run_id=run.id, risk_model=None)
        posture_route = RQ.with_quantum(s, TEAM, int(run.id), posture)  # what /posture serves
        row = {r["id"]: r for r in RL.list_run_rows(s, TEAM)["runs_list_data"]}[run.id]
        results = RRES.run_results(s, run, team_id=TEAM, risk_model=None, run_detail={})
        listed = RA.list_run_assets(s, team_id=TEAM, run=run, params={"page_size": 200})
        findings = RA.list_run_assets(s, team_id=TEAM, run=run, params={"page_size": 200}, view="findings")
        provenance = RD.provenance(s, run)
    return {"posture": posture, "posture_route": posture_route, "row": row, "card": results["dashboard"]["card_data"], "results": results,
            "list": listed, "findings": findings, "provenance": provenance}


def test_r3_02_one_asset_count_on_the_row_header_card_pdf_and_list(runs):
    got = _surfaces(runs, "sql")
    posture, row, card, listed = got["posture"], got["row"], got["card"], got["list"]
    # the staging shape: rows, distinct and listed all differ
    assert posture["asset_rows"] == 3 and posture["assets"] == 2 and listed["all_total"] == 4
    assert row["asset_count"] == posture["asset_rows"]  # list row and header
    assert card["total_crypto_assets"] == posture["asset_rows"]  # results card (was posture["assets"]: 2)
    assert card["distinct_assets"] == posture["assets"]
    assert sum(p["assets"] for p in got["provenance"]) == posture["asset_rows"]  # PDF provenance (was 4)
    assert sum(p["not_collected"] for p in got["provenance"]) == 1
    assert (listed["asset_total"], listed["coverage_total"], listed["deleted_total"]) == (3, 1, 0)
    assert listed["asset_total"] + listed["coverage_total"] + listed["deleted_total"] == listed["all_total"]


def test_r3_02_the_run_pdf_prints_the_same_asset_count():
    from backend.utilities.pdf.cbom_run_pdf import _assets_text

    assert _assets_text({"assets": 48, "asset_rows": 50}).startswith("50 (48 distinct")
    assert _assets_text({"assets": 3, "asset_rows": 3}) == "3"


def test_r3_03_quantum_vulnerable_jwks_keys_are_medium_findings_and_never_green(runs):
    """Review 6184809978 M1: a counted quantum-vulnerable public-key asset with no impact of its own is a Medium
    finding whatever its quantum risk grade (the code scan engine's rule); run #59's shape reads 16 · B."""
    got = _surfaces(runs, "oidc")
    posture, row, card, findings = got["posture"], got["row"], got["card"], got["findings"]
    posture_route = got["posture_route"]
    # staging run #59: two RSA-2048 JWKS keys, quantum-vulnerable, no impact of their own, 0 % readiness
    assert sum(posture["impacts"].values()) == 0
    assert posture["pqc_readiness_pct"] == 0
    q = posture.get("q_grades") or {}
    assert q.get("Q1", 0) + q.get("Q2", 0) == 2, q  # the grade stays on its own axis
    assert card["total_crypto_vulnerabilities"] == 2 and card["quantum_findings"] == 2
    assert (card["risk_score"], card["risk_grade"]) == (16, "B"), card
    risk = row["risk_data"]
    assert (risk["total_critical"], risk["total_high"], risk["total_medium"]) == (0, 0, 2)
    assert (row["risk_grade"], row["risk_score"]) == ("B", 16)
    assert findings["findings_total"] == 2 == len(findings["items"])
    assert all(i["impact"] == "Medium" for i in findings["items"])
    assert posture_route["impacts"]["Medium"] == 2 and posture_route["quantum_findings"] == 2
    # m1: the top risks list them as the findings table does
    assert {r["impact"] for r in posture_route["top_risks"]} == {"Medium"} and len(posture_route["top_risks"]) == 2
    assert got["list"]["findings_total"] == 2
    # and the team views count what the run counts, as a code scan counts a quantum-vulnerable RSA row
    view = load_team_cbom_view(runs.engine, TEAM, now=AT)
    keys = [a for a in view.assets if a.current and a.asset_type != "coverage" and a.title in ("943a", "9e7b")]
    assert len(keys) == 2 and all(a.impact == "Medium" for a in keys), [(a.title, a.impact) for a in keys]


def test_m2_every_impact_chip_equals_its_filter_and_findings_sort_worst_first(runs):
    """Review 6184809978 M2: the chips counted the quantum findings, the impact filter and the sort did not."""
    from backend.new_models import CbomCollectionRun
    from backend.utilities.cbom_sources import run_assets as RA

    with Session(runs.engine) as s:
        for label in ("oidc", "sql"):
            run = s.get(CbomCollectionRun, runs.runs[label])
            listed = RA.list_run_assets(s, team_id=TEAM, run=run, params={"page_size": 200})
            for impact, n in listed["facets"]["impact"].items():
                page = RA.list_run_assets(s, team_id=TEAM, run=run, params={"page_size": 200, "impact": impact})
                assert page["total"] == n, (label, impact, n, page["total"])
                assert all((i["impact"] or "none") == impact for i in page["items"]), (label, impact)
            order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
            findings = RA.list_run_assets(s, team_id=TEAM, run=run, params={"page_size": 200}, view="findings")
            ranks = [order[i["impact"]] for i in findings["items"]]
            assert ranks == sorted(ranks), (label, [i["impact"] for i in findings["items"]])
        oidc = s.get(CbomCollectionRun, runs.runs["oidc"])
        none = RA.list_run_assets(s, team_id=TEAM, run=oidc, params={"page_size": 200, "impact": "none"})
        assert none["total"] == 1 and none["items"][0]["type"] == "identity_provider"
        medium = RA.list_run_assets(s, team_id=TEAM, run=oidc, params={"page_size": 200, "impact": "Medium"})
        assert medium["total"] == 2

# ----------------------------------------------------------------------------- R3-05 D2
def test_r3_05_d2_shows_failed_latest_attempts_and_keeps_deleted_sources_out_of_included(stg3_view):
    d2 = _doc(stg3_view, "methodology-evidence-plan")
    # the CMDB source failed after its earlier success: named with its latest attempt, as D1's "Last attempt"
    assert "counted from the last completed collection because the latest attempt did not complete" in d2
    assert "CMDB payments production (FAILED, run #" in d2
    assert "Host key changed" in d2 and "host_key_changed" not in d2
    included = d2[d2.find("Every CBOM Sources collection this edition included"):]
    included = included[:included.find("Removed from scope: the last collections of deleted sources")]
    assert "Legacy DMZ appliance" not in included  # deleted: no longer "included"
    assert "Removed from scope: the last collections of deleted sources" in d2
    assert "Legacy DMZ appliance" in d2[d2.find("Removed from scope: the last collections"):]


# ----------------------------------------------------------------------------- R3-04 D13
def test_r3_04_each_cnsa_row_label_names_the_document_its_link_opens():
    from backend.utilities.pdf import cbom_deliverable_text as T

    rows = [r for r in T.pqc_timeline_rows() if "CNSA" in r.source]
    assert len(rows) == 2
    for r in rows:
        # the link's publication path (media.defense.gov/<year>/<Mon>/<day>) is named in the label
        year, month = r.url.split("media.defense.gov/")[1].split("/")[:2]
        word = {"Sep": "Sept", "May": "May"}[month]
        assert f"{word} {year}" in r.source, (r.source, r.url)
    advisory = next(r for r in rows if "advisory" in r.source)
    assert "2025/May/30" in advisory.url and "May 2025" in advisory.source
    faq = next(r for r in rows if "FAQ" in r.source)
    assert "2022/Sep/07" in faq.url and "Dec 2024" in faq.source


# ----------------------------------------------------------------------------- R3-06
def test_r3_06_d12_section_g_names_the_deleted_source(tmp_path):
    """Staging: the row was re-graded after its source was deleted (the source row is gone, so the re-grade wrote no
    source name) and section G's "Last read by (deleted)" was blank."""
    team = QA3Team(tmp_path / "g.db", runs=("every",))
    with team.engine.begin() as conn:  # as the scheduler's re-grade writes it once the source row is gone
        conn.execute(sa.text("UPDATE cbomriskregister SET source_name = NULL"))
    with Session(team.engine) as s:
        removed = RR.removed_from_scope(s, TEAM, items=50)
    assert removed["total"] == 1 and removed["items"][0]["source_name"] == "Legacy DMZ appliance"
    view = load_team_cbom_view(team.engine, TEAM, now=AT)
    d12 = _doc(view, "quantum-risk-register")
    assert "Legacy DMZ appliance" in d12[d12.find("G. Removed from scope"):]
    team.engine.dispose()


def test_r3_06_facet_chips_leave_out_a_deleted_source_s_rows(stg3):
    from backend.new_models import CbomCollectionRun
    from backend.utilities.cbom_sources import run_assets as RA

    with Session(stg3.engine) as s:
        run = s.get(CbomCollectionRun, stg3.runs["every"])
        listed = RA.list_run_assets(s, team_id=TEAM, run=run, params={"page_size": 200})
    # the deleted appliance's SSLv3 / 3DES endpoint is listed (badged) but no chip counts it
    assert listed["all_total"] == 2 and listed["deleted_total"] == 1 and listed["asset_total"] == 1
    assert sum(listed["facets"]["type"].values()) == 1, listed["facets"]
    assert listed["facets"]["impact"].get("Critical", 0) + listed["facets"]["impact"].get("High", 0) == 0


# ----------------------------------------------------------------------------- R3-07
def test_r3_07_top_risks_sorted_by_impact_then_score():
    from backend.utilities.cbom_sources.cbom_metrics import CodeRowSummary

    summary = CodeRowSummary()
    summary.top_risks = [
        {"algorithm_name": "MD5", "impact": "Medium", "risk_score": 9.5},
        {"algorithm_name": "RSA-1024", "impact": "High", "risk_score": 7.0},
        {"algorithm_name": "DES", "impact": "Critical", "risk_score": 6.0},
        {"algorithm_name": "SHA-1", "impact": "High", "risk_score": 8.0},
        {"algorithm_name": "AES", "impact": "Low", "risk_score": 9.9},
    ]
    assert [r["algorithm_name"] for r in summary.top(10)] == ["DES", "SHA-1", "RSA-1024", "MD5", "AES"]


# ----------------------------------------------------------------------------- minors
def test_minor_collector_codes_and_scan_statuses_print_in_words():
    from backend.utilities.cbom_sources.collections_view import reason_text
    from backend.utilities.dashboard.cbom_team_rollup import unread_text
    from backend.utilities.pdf.cbom_scope_register_pdf import status_word

    assert reason_text("host_key_changed") == "Host key changed"
    assert reason_text("web18.lab: host_key_changed (host key changed)") == "web18.lab: Host key changed (host key changed)"
    assert reason_text("unreachable: connection timed out") == "Unreachable: connection timed out"
    assert unread_text({"last_attempt_run_id": 51, "last_attempt_status": "failure",
                        "last_attempt_reason": "auth_failed"}) == ("FAILED", "run #51: Login failed")
    assert status_word("NOT_STARTED") == "Not started"
    assert status_word("failure") == "Failed"


def test_minor_d1_and_d12_have_their_own_document_ids(stg3_view):
    from backend.utilities.pdf.cbom_deliverable_common import document_id

    ids = {n: document_id(stg3_view, n) for n in (1, 2, 12, 13, 14)}
    assert len(set(i.rsplit("-", 1)[1] for i in ids.values())) == 5, ids


def test_minor_the_risk_tile_scope_leaves_out_deleted_sources(stg3, monkeypatch):
    """Guard (staging "55 targets" against the API's 54 was two captures minutes apart, one more collection between
    them): the tile counts what the API's scope counts, never a deleted source's collection."""
    from backend.utilities.cbom_sources.collections_view import is_deleted_source, load_sources_result
    from backend.utilities.dashboard import scan_list

    monkeypatch.setattr(scan_list, "get_findings_for_scan_id", lambda **_kw: [])
    with Session(stg3.engine) as s:
        sources = load_sources_result(s, TEAM, AT)
        board = scan_list.generate_cbom_dashboard_data([], sources, team_id=TEAM,
                                                       register_summary=RR.summary(s, TEAM, NOW), now=AT)
    current = [c for c in sources.collections if not is_deleted_source(c)]
    assert len(current) < len(sources.collections)
    assert board["card_data"]["risk_posture_scope"]["targets"] == len(current)


def test_q1_09_stored_pca_events_of_one_subject_spelled_twice_are_a_collector_change():
    """Staging QA2 Q1-09, still shown in round 3 (run #54's stored events): removed {"CommonName": ...} and new
    CN=... of the same ARN are one certificate."""
    import json
    from types import SimpleNamespace as NS

    from backend.utilities.cbom_sources import drift as DRIFT

    fixture = json.loads((Path(__file__).parent / "fixtures" / "qa2_run54_vs_run52_pca.json").read_text())
    events, n = [], 0
    for kind, side in (("removed_asset", "removed"), ("new_asset", "added"), ("resolved", "removed"),
                       ("opened", "added")):
        for e in fixture[side]:
            n += 1
            events.append(NS(id=n, scope="node", kind=kind, source_ref=e["source_name"], source_name=e["source_name"],
                             asset_key=e["key"], asset_label=e["label"],
                             code="QUANTUM_VULNERABLE" if kind in ("resolved", "opened") else None,
                             detail={"type": e["type"], "location": e["location"]}))
    hidden, changes = DRIFT.relabel_pairs(events)
    assert hidden == {e.id for e in events}  # every phantom event of both sources
    assert len(changes) == 2 and all(c["label"].startswith("CN=") for c in changes)
    # a real removal (another place) stays
    real = [NS(id=1, scope="node", kind="removed_asset", source_ref="s", source_name="s", asset_key="a",
               asset_label="CN=x · arn:1", code=None, detail={"type": "cloud_ca", "location": "arn:1"}),
            NS(id=2, scope="node", kind="new_asset", source_ref="s", source_name="s", asset_key="b",
               asset_label="CN=y · arn:1", code=None, detail={"type": "cloud_ca", "location": "arn:1"})]
    assert DRIFT.relabel_pairs(real) == (set(), [])
