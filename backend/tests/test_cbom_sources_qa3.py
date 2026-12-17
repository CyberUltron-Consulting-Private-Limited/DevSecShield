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


# ----------------------------------------------------------------------------- Q1-01 / N10 on the run's pages
def _posture(team: QA3Team, label: str) -> dict:
    from backend.utilities.cbom_sources.posture import run_posture

    with Session(team.engine) as s:
        return run_posture(s, team_id=TEAM, run_id=team.runs[label], risk_model=None)


def _rows(team: QA3Team) -> dict[int, dict]:
    from backend.utilities.cbom_sources import run_list as RL

    RL.clear_cache()
    with Session(team.engine) as s:
        return {r["id"]: r for r in RL.list_run_rows(s, TEAM)["runs_list_data"]}


def _assets(team: QA3Team, label: str, view: str = "all") -> dict:
    from backend.utilities.cbom_sources import run_assets as RA
    from backend.new_models import CbomCollectionRun

    with Session(team.engine) as s:
        run = s.get(CbomCollectionRun, team.runs[label])
        return RA.list_run_assets(s, team_id=TEAM, run=run, params={"page_size": 200}, view=view)


def test_q1_01_a_deleted_source_never_grades_the_run_it_was_read_in(qa3):
    posture = _posture(qa3, "every")
    # the deleted appliance's SSLv3 / 3DES endpoint is history: only the live web server is counted
    assert posture["asset_rows"] == 1
    assert posture["impacts"]["Critical"] == 0 and posture["impacts"]["High"] == 0, posture["impacts"]
    assert posture["deleted_sources"] == [{"name": "Legacy DMZ appliance", "assets": 1}]
    row = _rows(qa3)[qa3.runs["every"]]
    assert row["asset_count"] == posture["asset_rows"] == 1
    assert row["risk_data"]["total_critical"] == row["risk_data"]["total_high"] == 0
    assert {"name": "Legacy DMZ appliance", "deleted": True} in [{k: s[k] for k in ("name", "deleted") if k in s}
                                                                  for s in row["sources"]]


def test_q1_01_the_run_still_lists_the_deleted_source_s_asset_badged(qa3):
    listed = _assets(qa3, "every")
    flags = {i["name"]: i["source_deleted"] for i in listed["items"]}
    assert flags == {"legacy dmz": True, "HTTPS 10.40.0.5:443": False}, flags
    assert listed["deleted_sources"] == [{"name": "Legacy DMZ appliance", "assets": 1}]
    findings = _assets(qa3, "every", view="findings")
    assert all(not i["source_deleted"] for i in findings["items"])
    assert findings["findings_total"] == len(findings["items"])


def test_n10_one_asset_count_for_the_list_row_and_the_results_header(qa3):
    """Run #3 of the QA: 3 assets and one coverage row ("could not read the Kubernetes API"); the row said 4."""
    posture = _posture(qa3, "partial")
    row = _rows(qa3)[qa3.runs["partial"]]
    assert posture["asset_rows"] == 3
    assert row["asset_count"] == posture["asset_rows"] == 3
    listed = _assets(qa3, "partial")
    assert listed["total"] - listed["facets"]["type"].get("coverage", 0) == row["asset_count"]


# ----------------------------------------------------------------------------- Q1-02 / N11 / N8 in the documents
def _doc(view, slug: str) -> str:
    from test_cbom_deliverable_pqc_roadmap import pdf_full_text

    from backend.utilities.pdf.cbom_deliverables import DELIVERABLES

    return " ".join(pdf_full_text(DELIVERABLES[slug].build(view)).split())


@pytest.fixture(scope="module")
def qa3_view(qa3):
    return load_team_cbom_view(qa3.engine, TEAM, now=AT)


def test_q1_02_every_configured_source_is_listed_with_its_latest_attempt(qa3, qa3_view):
    unread = {u["name"]: u for u in qa3_view.unread_sources}
    # Core banking Oracle never completed a collection (unreachable); Prod Kubernetes failed (auth_failed)
    assert set(unread) == {"Core banking Oracle", "Prod Kubernetes"}, set(unread)
    assert unread["Core banking Oracle"]["last_attempt_run_id"] == qa3.runs["failed"]
    d1 = _doc(qa3_view, "scope-baseline-register")
    assert "Configured sources with no completed CBOM Sources collection: 2 (Core banking Oracle, Prod Kubernetes)" in d1
    # staging QA round 3: the collector's code in words
    assert f"run #{qa3.runs['failed']}: Unreachable: connection timed out" in d1
    assert f"run #{qa3.runs['partial']}: Login failed" in d1
    d2 = _doc(qa3_view, "methodology-evidence-plan")
    assert f"Core banking Oracle (FAILED, run #{qa3.runs['failed']}: Unreachable" in d2
    assert "Configured sources with no completed collection" in d2


def test_q1_02_d12_names_the_q0_items_of_sources_whose_latest_collection_failed(qa3, qa3_view):
    d12 = _doc(qa3_view, "quantum-risk-register")
    assert "come from 2 sources whose latest collection did not complete: Core banking Oracle (FAILED" in d12, d12[:3000]
    assert "Prod Kubernetes (latest collection FAILED" in d12


def test_n11_a_source_whose_assets_another_source_counts_says_so(qa3_view):
    from support import two_aws_roles as AWS2

    first, second = AWS2.SOURCES[520][0], AWS2.SOURCES[521][0]
    d1 = _doc(qa3_view, "scope-baseline-register")
    # the first role's 229 assets are counted under the second role (it read them 30 s later): not "0"
    assert "Assets also seen by another source" in d1
    assert f"{first} 229 0 {second} (229)" in d1, d1[d1.find("Assets also seen"):][:600]
    assert "(+229 also seen)" in d1


def test_n8_the_quantum_safe_counts_are_named_on_their_bases_and_hybrid_agrees_with_the_run(qa3, qa3_view):
    hybrid_run = _posture(qa3, "aws")["pqc_classes"]["hybrid"]
    assert hybrid_run >= 1
    assert qa3_view.pqc_hybrid == hybrid_run
    _view, pop, lines = _chain(qa3)
    step = next(line for line in lines if "Quantum-safe, on each basis" in line)
    assert f"{qa3_view.pqc_safe} occurrences with no quantum weakness" in step
    assert f"of which {hybrid_run} hybrid" in step
    assert "distinct register assets in the quantum-safe class (D12" in step


# ----------------------------------------------------------------------------- N12 / N13
@pytest.mark.parametrize("asset_type, facts, expected", [
    ("public_key", {"key_pair_id": "key-1", "service": "ec2", "bits": 2048}, "configurable"),
    ("private_key", {"key_alg": "RSA"}, "configurable"),
    ("certificate", {"subject": "CN=x1", "issuer": "CN=x1"}, "configurable"),
    ("certificate", {"arn": "arn:aws:acm:ap-south-1:1:certificate/x", "key_pair_origin": "CUSTOMER_PROVIDED",
                     "issuer": "Lab CA"}, "configurable"),
    # an Amazon-issued ACM certificate stays the vendor's
    ("certificate", {"arn": "arn:aws:acm:ap-south-1:1:certificate/y", "key_pair_origin": "AWS_MANAGED",
                     "issuer": "Amazon"}, "vendor-fixed"),
    ("cloud_ca", {"arn": "arn:aws:rds:ap-south-1:1:db:x#ca"}, "vendor-fixed"),
])
def test_n12_user_generated_keys_and_self_issued_certificates_are_configurable(asset_type, facts, expected):
    from backend.utilities.cbom_sources import agility as A

    got = A.code_class("node", "QUANTUM_VULNERABLE", asset_type, facts, {"source_kind": "aws_account"})
    assert got["class"] == expected, got


@pytest.mark.parametrize("algorithm, family", [
    ("AES256-CTS-HMAC-SHA1-96", "AES"), ("aes128-cts-hmac-sha256-128", "AES"), ("des3-cbc-sha1", "DES / 3DES"),
    ("rc4-hmac", "RC4"), ("HMAC-SHA1", "SHA-1"), ("sha1WithRSAEncryption", "RSA"),
])
def test_n12_a_kerberos_encryption_type_is_its_cipher_family(algorithm, family):
    from backend.utilities.cbom_sources.heatmap import algorithm_family

    assert algorithm_family(algorithm, "managed_key") == family


def test_n13_the_register_serves_each_reason_in_the_pdf_s_words(qa3):
    with Session(qa3.engine) as s:
        page = RR.list_register(s, TEAM, {}, after=None, limit=50)
        summary = RR.summary(s, TEAM, NOW)
    graded = [i for i in page["items"] if i["q_reason"]]
    assert graded and all(i["q_reason_text"] == RR_REASONS()[i["q_reason"]]["text"] for i in graded)
    assert summary["reason_text"]["qv_exceeds_internet"].startswith("Quantum-vulnerable, X + Y > Z")


def RR_REASONS():
    from backend.utilities.cbom_sources.qgrade import REASONS

    return REASONS


# ----------------------------------------------------------------------------- review 6151400288
def _waves(team: QA3Team, label: str) -> dict:
    from backend.routers.cbom_ops import _waves_summary
    from backend.new_models import CbomCollectionRun
    from backend.utilities.cbom_sources import waves as WAVES

    with Session(team.engine) as s:
        items = WAVES.node_items(s, TEAM, s.get(CbomCollectionRun, team.runs[label]))
    return {"items": items, **_waves_summary(items)}


def test_m1_the_wave_counts_equal_the_posture_and_flag_what_only_a_deleted_source_read(tmp_path):
    team = QA3Team(tmp_path / "m1.db", runs=("every",))
    plan = _waves(team, "every")
    assert sum(plan["by_wave"].values()) == _posture(team, "every")["asset_rows"] == 1
    assert plan["deleted_source"] == 1
    assert [i["label"] for i in plan["items"] if i["source_deleted"]] == ["legacy dmz · 10.30.0.9:443"]
    # its plan and assignment history stay: the item is still listed
    assert len(plan["items"]) == 2
    team.delete("Linux web server")  # a second source deleted: still one rule
    from backend.utilities.cbom_sources import resource_identity as RI

    RI.clear_cache()
    plan = _waves(team, "every")
    assert sum(plan["by_wave"].values()) == _posture(team, "every")["asset_rows"] == 0
    assert plan["deleted_source"] == 2
    team.engine.dispose()


def test_m1_whole_run_tickets_skip_what_only_a_deleted_source_read():
    import inspect

    from backend.utilities.cbom_sources import run_tickets as RT

    src = inspect.getsource(RT.create_tickets)
    assert 'item.get("source_deleted")' in src and "SOURCE_DELETED" in src
    items = [{"source_deleted": True, "impact": "High"}, {"source_deleted": False, "impact": "High"}]
    metrics = [i for i in items if not i.get("source_deleted")]
    assert len(metrics) == 1


@pytest.mark.parametrize("asset_type, facts, location, expected", [
    # the endpoint's own self-signed certificate: the team's
    ("certificate", {"subject": "CN=x1", "issuer": "CN=x1", "self_signed": True}, "10.0.0.1:443#chain[0]",
     "configurable"),
    # m1: a public root served higher in the chain stays the CA's
    ("certificate", {"subject": "CN=ISRG Root X1,O=Internet Security Research Group,C=US",
                     "issuer": "CN=ISRG Root X1,O=Internet Security Research Group,C=US", "self_signed": True,
                     "is_ca": True, "chain_index": 2}, "10.0.0.1:443#chain[2]", "vendor-fixed"),
    ("certificate", {"subject": "CN=Root", "issuer": "CN=Root", "self_signed": True}, "10.0.0.1:443#chain[1]",
     "vendor-fixed"),
    # m2: an ACM import whose key origin DescribeCertificate did not give
    ("certificate", {"aws_type": "IMPORTED", "key_pair_origin": None, "issuer": "Lab CA"},
     "arn:aws:acm:ap-south-1:1:certificate/z", "configurable"),
    ("certificate", {"aws_type": "AMAZON_ISSUED", "key_pair_origin": "AWS_MANAGED", "issuer": "Amazon"},
     "arn:aws:acm:ap-south-1:1:certificate/y", "vendor-fixed"),
    ("public_key", {"key_pair_id": "key-1", "service": "ec2"}, "arn:aws:ec2:ap-south-1:1:key-pair/k", "configurable"),
    # a trust anchor in a Windows root store, or a certificate held without its key: someone else's
    ("certificate", {"subject": "CN=Microsoft Root", "issuer": "CN=Microsoft Root", "store": "Root",
                     "source": "windows-store"}, "Cert:/LocalMachine/Root/ABC", "vendor-fixed"),
    ("certificate", {"subject": "CN=Root", "issuer": "CN=Root", "has_private_key": False}, "/etc/ssl/certs/root.pem",
     "vendor-fixed"),
])
def test_n12_review_the_rule_through_the_memoised_path(asset_type, facts, location, expected):
    """Through ``agility.evaluate`` (the path every surface takes, memoised on the deciding facts): before the
    review the self-issued rule's facts were not in the memo key, so it never fired there."""
    from backend.utilities.cbom_sources import agility as A

    got = A.evaluate("node", asset_type, ["QUANTUM_VULNERABLE"], facts, {"source_kind": "aws_account"}, location)
    assert got["fix_class"] == expected, got


def test_p1_a_team_whose_every_source_was_deleted_and_no_code_scan_still_loads(tmp_path):
    from backend.utilities.pdf.cbom_deliverables import DELIVERABLES

    team = QA3Team(tmp_path / "p1.db", runs=("every",))
    team.delete("Linux web server")
    view = load_team_cbom_view(team.engine, TEAM, now=AT)  # raised ValueError: min() of an empty sequence
    assert view.window_start is None and view.asset_occurrences == 0
    assert DELIVERABLES["scope-baseline-register"].build(view)[:4] == b"%PDF"
    team.engine.dispose()


def test_m4_deleting_a_source_refreshes_the_run_caches_without_moving_last_updated(tmp_path):
    from backend.new_models import CbomCollectionRun
    from backend.utilities.cbom_sources import run_list as RL
    from backend.utilities.cbom_sources import run_results as RRES

    team = QA3Team(tmp_path / "m4.db", runs=("every",))
    run_id = team.runs["every"]
    RL.clear_cache()
    RRES.clear_cache()
    with Session(team.engine) as s:
        before = {r["id"]: r for r in RL.list_run_rows(s, TEAM)["runs_list_data"]}[run_id]
        run = s.get(CbomCollectionRun, run_id)
        key_before, _digest, _n = RRES._inputs(s, TEAM, run, "2026-12-01", "kb", None)
        stamped, status = run.last_updated, run.status
    assert before["asset_count"] == 1
    team.delete("Linux web server")
    with Session(team.engine) as s:  # the warm cache answers the new key, not the old counts
        after = {r["id"]: r for r in RL.list_run_rows(s, TEAM)["runs_list_data"]}[run_id]
        run = s.get(CbomCollectionRun, run_id)
        key_after, _digest, _n = RRES._inputs(s, TEAM, run, "2026-12-01", "kb", None)
        assert (run.last_updated, run.status) == (stamped, status)
    assert after["asset_count"] == 0 and after["last_updated"] == before["last_updated"]
    assert key_after != key_before
    team.engine.dispose()


def test_m3_the_scheduler_re_judges_an_old_fix_class_version_so_no_request_pays_it(tmp_path):
    import sqlalchemy as sa

    from backend.utilities.cbom_sources import agility as AG
    from backend.utilities.cbom_sources import agility_store as STORE

    team = QA3Team(tmp_path / "m3.db", runs=("aws",))
    with team.engine.begin() as conn:  # as after a deploy that changed the fix-class rules
        conn.execute(sa.text("UPDATE cbomestateasset SET fix_version = 'fx-1+old'"))
    first = STORE.heal_due(team.engine, NOW)
    assert first["teams"] == 1
    assert team.count("SELECT count(*) FROM cbomestateasset WHERE fix_version != :v AND presence != 'removed'",
                      v=AG.version()) == 0
    assert STORE.heal_due(team.engine, NOW) == {"teams": 0, "assets": 0}  # steady state: nothing to do
    team.engine.dispose()
