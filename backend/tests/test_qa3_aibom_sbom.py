"""Pre-staging QA round 3 (local stack 3): the AI BOM and SBOM findings N3, N4, N5, N17, N19, N20 and Q2-10.

* N3  one model count: the PDF's "Models" row counts the models in use and the weight files, as the results card and
      the CycloneDX / SPDX files do (the engine side is aibom/tests/test_aibom_qa3.py).
* N4  four weight files with "LicenseRef-not-declared" read "Unlicensed 0"; the card's "Governance Ready 35.3%" (green,
      from "assets with a licence and a card") sat beside the PDF's 0% pass and 26 fails. Now one unlicensed rule
      (``aibom_license.unlicensed_reason``) and one readiness basis (``aibom_applicability.readiness``: the regulatory
      checks' pass / (pass + fail)) on the card, the team dashboard and the PDF.
* N5  an SBOM whose only vulnerabilities are guessed-version matches printed "100 · F Critical risk (unverified)" in
      red: now "Unverified · worst case F" in amber, the number unchanged, and the method says what "unverified" means.
* N17 the SBOM list rows carry the flat ``risk_score`` / ``risk_grade`` / ``risk_label`` (the CBOM rows' fields).
* N19 "0/17 findings resolved" with no flag raised: the remediation progress counts flagged rows only.
* N20 a flat SBOM dependency graph (every component off the subject, none with its own relationships) passed NTIA
      "Dependency relationship 32/32": now partial ("flat").
* Q2-10 the AI BOM PDF printed the raw enums External_Provider, Local_Model_File, Ml_Framework.

Run (backend/): PYTHONPATH=.. python -m pytest tests/test_qa3_aibom_sbom.py -q
"""
from __future__ import annotations

import copy
import io
import pathlib
import types

import pypdf
import pytest

from backend.tests.test_sbom_d4_pdf import ROOT, SBOM
from backend.tests.test_sbom_review_6032108510 import _bom_with_pillow, _guessed_rows

_NOT_DECLARED = "LicenseRef-not-declared"


def _weight(i: int) -> dict:
    return {"title": f"weights_{i}.bin", "component_name": f"weights_{i}.bin", "component_kind": "model_file",
            "component_type": "local_model_file", "source": "local", "license": _NOT_DECLARED, "impact": "Medium",
            "risk_category": "license_compliance_gap", "flag_codes": ["MODEL_FILE_NO_LICENSE"],
            "compliance_controls": {"ISO42001_1": "ISO 42001 - AI Risk Management"},
            "location": f"output/weights_{i}.bin"}


def _rows() -> list[dict]:
    """SmarterRouter's shape: 4 unlicensed weight files, a provider-served model, a model whose licence nobody knows,
    the hosted APIs, a local model server, a licensed library and a library the offline manifest did not resolve."""
    rows = [_weight(i) for i in range(4)]
    rows += [
        {"title": "gpt-4o", "component_name": "gpt-4o", "component_kind": "model", "component_type": "external_provider",
         "source": "openai", "license": "LicenseRef-proprietary", "impact": "Low", "flag_codes": []},
        {"title": "pyannote", "component_name": "pyannote", "component_kind": "model",
         "component_type": "local_model_file", "source": "local", "license": "NOASSERTION", "impact": "Low",
         "flag_codes": ["MODEL_LICENSE_UNKNOWN"], "compliance_controls": {"ISO42001_1": "x"}},
        {"title": "OpenAI API", "component_name": "OpenAI API", "component_kind": "cloud_service",
         "component_type": "external_provider", "source": "openai", "license": "LicenseRef-proprietary",
         "impact": "Low", "flag_codes": []},
        {"title": "Ollama (local)", "component_name": "Ollama (local)", "component_kind": "endpoint",
         "component_type": "local_model_server", "source": "ollama", "license": "NOASSERTION", "impact": "Low",
         "flag_codes": []},
        {"title": "pandas", "component_name": "pandas", "component_kind": "framework", "component_type": "ml_framework",
         "source": "pypi", "license": "BSD-3-Clause", "impact": "Low", "flag_codes": []},
        {"title": "obscure-lib", "component_name": "obscure-lib", "component_kind": "framework",
         "component_type": "ml_framework", "source": "pypi", "license": "NOASSERTION", "impact": "Low",
         "flag_codes": ["FRAMEWORK_LICENSE_UNKNOWN"], "compliance_controls": {"ISO42001_1": "x"}},
    ]
    return rows


def _fw(passed: int, failed: int, nbe: int, title: str) -> dict:
    return {"title": title, "pass": passed, "pass_with_evidence": 0, "fail": failed, "not_bom_evidenceable": nbe,
            "out_of_scope": 0, "na": 0, "coverage": (passed / (passed + failed)) if passed + failed else None,
            "requirements": []}


def _compliance() -> dict:
    """zsh_codex's checks (dl/scan7-ai_bom/report.txt:815-828): 0 pass, 26 fail."""
    return {"cert_in_aibom": _fw(0, 2, 30, "CERT-In AIBOM"), "rbi_free_ai": _fw(0, 10, 13, "RBI FREE-AI"),
            "nist_rmf": _fw(0, 5, 11, "NIST AI RMF"), "eu_ai_act_annexIV": _fw(0, 9, 8, "EU AI Act Annex IV"),
            "sebi_cscrf_aibom": _fw(3, 1, 4, "SEBI CSCRF"), "disclaimer": "advisory"}


def _bom() -> dict:
    comps = [{"type": "machine-learning-model", "name": "gpt-4o", "bom-ref": "modelref-gpt-4o",
              "properties": [{"name": "model:reference_type", "value": "usage"}]}]
    comps += [{"type": "machine-learning-model", "name": f"weights_{i}.bin", "bom-ref": f"modelfile-{i}",
               "properties": [{"name": "model:weight_file", "value": "true"}]} for i in range(4)]
    # a BOM stored before QA3 N3 still lists a catalog name as a component: never counted as a model
    comps.append({"type": "machine-learning-model", "name": "claude-3-opus", "bom-ref": "modelref-claude-3-opus",
                  "properties": [{"name": "model:reference_type", "value": "catalog"}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"properties": [
        {"name": "aibom:model_mentions_catalog", "value": "1"}]}, "components": comps}


def _payload() -> dict:
    return {"results": _rows(), "ai_bom_json": _bom(), "ai_bom_compliance": _compliance(), "duration_of_scan": 2.0}


def _pdf_text(tmp_path: pathlib.Path, payload: dict) -> str:
    from backend.utilities.pdf.ai_bom_pdf import generate_pdf

    out = tmp_path / "aibom.pdf"
    generate_pdf(payload, str(out))
    reader = pypdf.PdfReader(io.BytesIO(out.read_bytes()))
    return " ".join(" ".join(page.extract_text() or "" for page in reader.pages).split())


def _card(monkeypatch, payload: dict, findings: list | None = None) -> dict:
    from backend.utilities.dashboard import scan as dashboard

    monkeypatch.setattr(dashboard, "get_findings_for_scan_id", lambda *a, **k: findings or [])
    out = dashboard.generate_scan_dashboard("ai_bom", scan_object=types.SimpleNamespace(
        id=1, scan_status="success", scan_data=payload))
    return out


# --------------------------------------------------------------------------- N4 unlicensed
def test_n4_unlicensed_counts_weight_files_and_unknown_model_licences_with_the_reason():
    from backend.utilities.dashboard.aibom_license import UNLICENSED_NOT_DECLARED, UNLICENSED_UNKNOWN, unlicensed_reason

    assert unlicensed_reason(_NOT_DECLARED, model=True, service=False) == UNLICENSED_NOT_DECLARED
    assert unlicensed_reason("NOASSERTION", model=True, service=False) == UNLICENSED_UNKNOWN
    assert unlicensed_reason("LicenseRef-proprietary", model=True, service=False) is None
    assert unlicensed_reason("NOASSERTION", model=False, service=True) is None  # a model server
    assert unlicensed_reason("NOASSERTION", model=False, service=False) is None  # library: "licence unknown" (M7)
    assert unlicensed_reason(_NOT_DECLARED, model=False, service=False) == UNLICENSED_NOT_DECLARED


def test_n4_card_and_pdf_count_the_same_unlicensed_assets(monkeypatch, tmp_path):
    card = _card(monkeypatch, _payload())["card_data"]
    assert card["total_unlicensed_assets"] == 5
    assert card["unlicensed_reasons"] == {"no licence declared": 4, "model licence unknown": 1}
    text = _pdf_text(tmp_path, _payload())
    assert "Unlicensed assets 5 (1 model licence unknown, 4 no licence declared)" in text
    assert "UNLICENSED 5" in text.upper()


# --------------------------------------------------------------------------- N4 governance readiness
def test_n4_one_governance_readiness_basis_on_card_and_pdf(monkeypatch, tmp_path):
    card = _card(monkeypatch, _payload())["card_data"]
    # no team profile: every framework the scan is in the scope of (as the PDF without a profile)
    assert card["governance_readiness_score"] == pytest.approx(3 / 30 * 100, abs=0.05)
    assert card["governance_readiness"]["fail"] == 27 and card["governance_readiness"]["pass"] == 3
    text = _pdf_text(tmp_path, _payload())
    assert "Governance readiness: 10% (3 pass, 27 fail" in text


def test_n4_readiness_follows_the_team_profile_like_the_pdf(tmp_path):
    from backend.utilities.compliance import aibom_applicability as A

    bank = {"entity": "bank", "jurisdiction": "IN", "flags": []}
    r = A.readiness(_compliance(), bank)
    # a bank not regulated by SEBI: SEBI CSCRF does not bind it, so 0 pass of 26 decided, as the QA PDF printed
    assert (r["score"], r["pass"], r["fail"]) == (0.0, 0, 26)
    payload = {**_payload(), A.PROFILE_KEY: bank}
    assert "Governance readiness: 0% (0 pass, 26 fail" in _pdf_text(tmp_path, payload)
    assert A.readiness({}, None)["score"] is None  # nothing decided: "n/a", never 0% or 100%


def test_n4_team_dashboard_uses_the_same_basis(monkeypatch):
    from backend.utilities.dashboard import scan_list

    monkeypatch.setattr(scan_list, "get_findings_for_scan_id", lambda *a, **k: [])
    scan = types.SimpleNamespace(id=1, scan_status="success", scan_type="ai_bom", title="r", scan_data=_payload(),
                                 scan_metadata={}, created_at=None)
    card = scan_list.generate_ai_bom_dashboard_data([scan], profile={"entity": "bank", "jurisdiction": "IN",
                                                                     "flags": []})["card_data"]
    assert (card["governance_readiness_score"], card["total_unlicensed_assets"]) == (0.0, 5)


# --------------------------------------------------------------------------- N19
def test_n19_remediation_counts_flagged_rows_only(monkeypatch):
    rows = _rows()
    findings = [{"_id": i, "finding_data": row, "finding_status": "not_started"} for i, row in enumerate(rows)]
    remediation = _card(monkeypatch, _payload(), findings)["remediation_actions_required"]
    assert remediation["total_findings"] == 6  # 4 weight files, the unknown-licence model, the unresolved library
    assert remediation["total_inventoried"] == len(rows) == 10
    # a stored row without flag_codes: flagged when the adapter filled its compliance map
    from backend.utilities.dashboard.aibom_provider import is_flagged_finding

    assert is_flagged_finding({"compliance_controls": {"ISO42001_1": "x"}})
    assert not is_flagged_finding({"compliance_controls": {}})
    assert not is_flagged_finding({"flag_codes": [], "compliance_controls": {"x": "y"}})


# --------------------------------------------------------------------------- N3 + Q2-10 (PDF)
def test_n3_pdf_models_row_is_the_page_count(tmp_path):
    text = _pdf_text(tmp_path, _payload())
    assert "Models 5 (1 in use, 4 weight files)" in text
    assert "Models in use" not in text and "Model weight files" not in text


def test_q2_10_pdf_prints_the_ui_type_labels(tmp_path):
    text = _pdf_text(tmp_path, _payload())
    for raw in ("External_Provider", "Local_Model_File", "Ml_Framework", "Local_Model_Server", "ml_framework",
                "local_model_file", "license_compliance_gap"):
        assert raw not in text, raw  # the type table and every finding card
    for label in ("External provider", "Local model file", "ML framework", "Local model server"):
        assert label in text, label


# --------------------------------------------------------------------------- N5
def _sbom_pdf_text(tmp_path, rows, bom) -> str:
    from backend.utilities.pdf.sbom_sca_pdf import generate_pdf

    out = tmp_path / "sbom.pdf"
    generate_pdf({"results": rows, "duration_of_scan": 3.0, "sbom_json": bom}, str(out))
    pages = pypdf.PdfReader(io.BytesIO(out.read_bytes())).pages
    return " ".join((pages[0].extract_text() or "").split())


def test_n5_sbom_only_guessed_matches_reads_unverified_worst_case_not_critical(tmp_path):
    text = _sbom_pdf_text(tmp_path, _guessed_rows(7), _bom_with_pillow())
    assert "Unverified · worst case F" in text
    assert "Critical risk" not in text
    assert "100" in text  # the number stays the list row's and the card's (Rule P)
    assert "Unverified: a vulnerability matched on a version guessed from a manifest range" in text


def test_n5_kpi_grade_cell_is_amber_for_an_unverified_worst_case():
    from backend.utilities.pdf.report_branding import (
        PILL_CRITICAL_FG,
        PILL_MEDIUM_FG,
        build_kpi_grid,
        get_report_styles,
        grade_colors,
    )

    assert grade_colors("F", unverified=True)[1] == PILL_MEDIUM_FG
    assert grade_colors("F")[1] == PILL_CRITICAL_FG  # a confirmed F stays red
    assert grade_colors("A", unverified=True) == grade_colors("A")
    build_kpi_grid(total_issues=0, critical=0, high=0, scan_time="1s", styles=get_report_styles(), risk_score=100,
                   risk_grade="F", risk_band="Unverified · worst case F", risk_unverified=True)


# --------------------------------------------------------------------------- N17
def test_n17_sbom_list_row_carries_the_flat_risk_fields():
    from backend.utilities.db.scan_list_item import return_sbom_sca_list_item

    owner = types.SimpleNamespace(email="qa@example.test", full_name="QA", first_name="Q", last_name="A")
    base = dict(id=11, title="pcap-hunter", created_at=None, last_updated=None, scan_status="success",
                credit_consumed=1, owner_user=owner, info=None, scan_metadata={})
    unverified = return_sbom_sca_list_item(types.SimpleNamespace(**base, scan_data={"results": _guessed_rows(7)}))
    p = unverified["risk_posture"]
    assert (unverified["risk_score"], unverified["risk_grade"], unverified["risk_label"]) == (
        p["score"], p["grade"], p["label"])
    failed = return_sbom_sca_list_item(types.SimpleNamespace(**{**base, "scan_status": "failure"}, scan_data={}))
    assert failed["risk_score"] is None and failed["risk_grade"] is None


# --------------------------------------------------------------------------- N20
def _flat_bom() -> dict:
    bom = copy.deepcopy(SBOM)
    bom["dependencies"] = [{"ref": ROOT, "dependsOn": [c["bom-ref"] for c in bom["components"]]}]
    return bom


def test_n20_flat_graph_is_partial_not_pass():
    from backend.utilities.compliance.sbom_minimum_elements import minimum_elements

    row = next(r for r in minimum_elements(_flat_bom())["rows"] if r["ntia"] == "NTIA-5")
    assert row["status"] == "partial" and "flat" in row["element"]
    real = next(r for r in minimum_elements(SBOM)["rows"] if r["ntia"] == "NTIA-5")
    assert real["status"] == "pass" and "flat" not in real["element"]
    # every component with an entry of its own (an empty one: known to have none) is a real, shallow graph
    leaves = _flat_bom()
    leaves["dependencies"] += [{"ref": c["bom-ref"]} for c in leaves["components"]]
    assert next(r for r in minimum_elements(leaves)["rows"] if r["ntia"] == "NTIA-5")["status"] == "pass"


def test_n20_downloaded_sbom_says_flat_with_compositions():
    from backend.utilities.compliance.sbom_cyclonedx import sanitize_industry_sbom

    bom = _flat_bom()
    bom["metadata"]["properties"] = [{"name": "dss:dependency_graph", "value": "declared"}]  # the worker's word
    out = sanitize_industry_sbom(bom)
    props = {p["name"]: p["value"] for p in out["metadata"]["properties"]}
    assert props["dss:dependency_graph"] == "flat"
    assert out["compositions"][0]["aggregate"] == "unknown"
    assert sanitize_industry_sbom(copy.deepcopy(SBOM)).get("compositions") is None


# --------------------------------------------------------------------------- review 6152622568 of #530, M3
def _sbom_scan(sid: int, confirmed: list[str], guessed: list[str]):
    from backend.tests.test_cross_product_risk_round2 import GUESSED, INVENTORY, _rows, _scan

    scan = _scan("sbom_sca", [], sid=sid)
    scan.scan_data["results"] = [dict(INVENTORY), *_rows(confirmed, dependency="ok==1.0"),
                                 *_rows(guessed, **GUESSED)]
    scan.title = f"target-{sid}"
    scan.scan_metadata = {"repo_url": f"https://example.test/r{sid}", "branch": "main"}
    return scan


def test_m3_team_tile_with_confirmed_criticals_is_scored_not_unverified():
    """vfa-review (6 C, 17 H confirmed) next to pcap-hunter (only guessed matches): the team tile is a confirmed
    grade with the guessed matches as its note, never grey "Unverified · worst case F"."""
    from backend.utilities.dashboard import risk_scale
    from backend.utilities.dashboard.risk_rollup import sbom_team_posture

    vfa = _sbom_scan(31, ["Critical"] * 6 + ["High"] * 17, [])
    pcap = _sbom_scan(32, [], ["Critical"] * 7)
    tile = sbom_team_posture([vfa, pcap])
    assert tile[risk_scale.STATUS_KEY] == "scored"
    assert tile[risk_scale.POSTURE_KEY]["grade"] == "F"
    assert tile[risk_scale.UNVERIFIED_KEY]["count"] == 7  # the note still says so


def test_m3_team_tile_of_only_unverified_targets_stays_unverified():
    from backend.utilities.dashboard import risk_scale
    from backend.utilities.dashboard.risk_rollup import sbom_team_posture

    tile = sbom_team_posture([_sbom_scan(33, [], ["Critical"] * 7), _sbom_scan(34, [], ["High"] * 2)])
    assert tile[risk_scale.STATUS_KEY] == "unverified"
