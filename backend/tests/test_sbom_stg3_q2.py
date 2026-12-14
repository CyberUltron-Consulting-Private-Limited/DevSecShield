"""Staging QA round 3, lane q2 (D4): the SBOM exports and PDF.

* N-Q2-4: a GitHub Action's branch ref keeps its whole version ("release/v1"), consistent with its purl; the VEX
  and the PDF say why the match is unverified.
* m-Q2-15: a registry (PyPI, npm, GitHub for a non-GitHub Action) is never a component's supplier.
* N-Q2-7: the SBOM PDF's framework table has readable names, only the frameworks that bind the team, and a heading
  that says what it lists.
* N-Q2-8: no heading-only "Findings Catalog (cont.)" pages; a four-digit "#" fits its column; the "Packages with no
  known vulnerability" heading travels with its rows.
* m-Q2-14: a vulnerability's PDF title is "<advisory> in <package>", never "Inventory: <package>".
"""
from __future__ import annotations

import io
import re

import pypdf
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate

from backend.utilities.compliance import bom_applicability
from backend.utilities.compliance.sbom_cyclonedx import _supplier
from backend.utilities.compliance.sbom_identity import parse_pkg
from backend.utilities.compliance.sbom_minimum_elements import _supplier as element_supplier
from backend.utilities.pdf.rbi_compliance_pdf import append_rbi_compliance_pdf_section
from backend.utilities.pdf.sbom_sca_pdf import _short_finding_title, generate_pdf

ACTION = "pkg:github/pypa/gh-action-pypi-publish@release%2Fv1"


def _pdf_pages(path) -> list[str]:
    reader = pypdf.PdfReader(io.BytesIO(path.read_bytes()))
    return [page.extract_text() or "" for page in reader.pages]


# ------------------------------------------------------------------------------------------------------ N-Q2-4
def test_branch_ref_version_is_kept_whole() -> None:
    got = parse_pkg(name="pypa/gh-action-pypi-publish", version="release/v1", purl=ACTION)
    assert got.version == "release/v1"
    assert parse_pkg(dependency="pypa/gh-action-pypi-publish==release/v1").version == "release/v1"
    # two candidate versions still give the first
    assert parse_pkg(dependency="cryptography@46.0.2/46.0.3 (python)").version == "46.0.2"


def test_vex_says_why_a_ref_match_is_unverified() -> None:
    from backend.utilities.compliance.cert_in.vex import build_vex

    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:3e1b6f0e-1111-4c2a-9a55-0d2c1f6b7a10",
        "version": 1, "metadata": {"timestamp": "2026-12-03T00:00:00Z"},
        "components": [{"bom-ref": ACTION, "type": "library", "name": "pypa/gh-action-pypi-publish",
                        "version": "release/v1", "purl": ACTION}],
        "vulnerabilities": [{"id": "GHSA-5xjx-3w67-w9x9", "affects": [{"ref": ACTION}],
                             "properties": [{"name": "dss:version_guessed_from",
                                             "value": "ref release/v1 (a branch or tag, not a fixed version or "
                                                      "commit SHA)"}]}],
    }
    vex = build_vex(bom=bom)
    detail = vex["vulnerabilities"][0]["analysis"]["detail"]
    assert "branch or tag ref" in detail and "lower bound" not in detail


# ------------------------------------------------------------------------------------------------------ m-Q2-15
def test_registry_is_never_the_supplier() -> None:
    assert _supplier({"purl": "pkg:pypi/requests@2.31.0"}, None) is None
    assert _supplier({"purl": "pkg:npm/lodash@4.17.21"}, None) is None
    assert _supplier({"purl": ACTION}, None) == {"name": "pypa"}
    assert _supplier({"purl": "pkg:github/actions/checkout@v4"}, None) == {"name": "GitHub"}
    assert _supplier({"purl": "pkg:npm/%40babel/core@7.0.0"}, None) == {"name": "@babel"}
    assert _supplier({"purl": "pkg:golang/github.com/gin-gonic/gin@1.9.1"}, None) == {"name": "gin-gonic"}
    assert _supplier({"purl": "pkg:pypi/x@1", "supplier": {"name": "PyPI"}}, None) is None
    assert _supplier({"purl": "pkg:pypi/x@1", "supplier": {"name": "Acme Corp"}}, None) == {"name": "Acme Corp"}
    # the element table counts the same way
    assert not element_supplier({"supplier": {"name": "PyPI"}, "purl": "pkg:pypi/x@1"})
    assert not element_supplier({"supplier": {"name": "GitHub"}, "purl": ACTION})
    assert element_supplier({"supplier": {"name": "GitHub"}, "purl": "pkg:github/actions/checkout@v4"})
    assert element_supplier({"supplier": {"name": "pypa"}, "purl": ACTION})


# ------------------------------------------------------------------------------------------------------ N-Q2-7
def _fw(passed: int, fail: int, nbe: int = 0) -> dict:
    return {"pass": passed, "fail": fail, "not_bom_evidenceable": nbe, "out_of_scope": 0,
            "coverage": passed / (passed + fail) if passed + fail else None}


def test_sbom_framework_table_is_readable_and_filtered(tmp_path) -> None:
    compliance = {"rbi_free_ai_supply": _fw(3, 1), "ntia_minimum_elements": _fw(6, 4),
                  "nist_ssdf": _fw(2, 0), "cert_in_sbom": _fw(12, 5, 20), "sebi_cscrf_sbom": _fw(4, 2),
                  "disclaimer": "Advisory."}
    payload = {"sbom_compliance": compliance,
               bom_applicability.PDF_PROFILE_KEY: {"profile": {"jurisdiction": "IN", "entity": "nbfc", "flags": []},
                                                   "declared": True}}
    styles = getSampleStyleSheet()
    story: list = []
    append_rbi_compliance_pdf_section(story, payload, styles["Heading2"], styles["Normal"], styles["Normal"])
    out = tmp_path / "rbi.pdf"
    SimpleDocTemplate(str(out), pagesize=letter).build(story)
    text = " ".join(" ".join(_pdf_pages(out)).split())
    assert "Regulatory and standards mapping (Advisory)" in text
    assert "RBI FREE-AI Compliance" not in text
    for label in ("NTIA Minimum Elements", "NIST SSDF (SP 800-218)", "CERT-In SBOM", "RBI FREE-AI (Supply Chain)"):
        assert label in text, label
    for raw in ("ntia_minimum_elements", "cert_in_sbom", "rbi_free_ai_supply", "nist_ssdf"):
        assert raw not in text, raw
    table_part = text.split("Not applicable to this team")[0]
    assert "SEBI CSCRF" not in table_part
    assert re.search(r"Not applicable to this team's regulatory profile, so not listed: SEBI CSCRF", text)


# ------------------------------------------------------------------------------------------------------ N-Q2-8
def _rows(n: int) -> list[dict]:
    rows = []
    for i in range(n):
        rows.append({"detected_by": "grype", "vuln_id": f"GHSA-aaaa-bbbb-{i:04d}", "impact": "High",
                     "title": f"GHSA-aaaa-bbbb-{i:04d} in handlebars 4.0.{i % 20}",
                     "description": "Prototype pollution", "dependency": f"handlebars==4.0.{i % 20}",
                     "purl": f"pkg:npm/handlebars@4.0.{i % 20}", "cves": {f"GHSA-aaaa-bbbb-{i:04d}": "x"},
                     "location": "/package-lock.json", "inventory_only": False, "vuln_assessed": True})
    for i in range(70):
        rows.append({"dependency": f"some-long-package-name-number-{i}==1.{i}.0",
                     "purl": f"pkg:npm/some-long-package-name-number-{i}@1.{i}.0", "inventory_only": True,
                     "vuln_assessed": True, "cves": {}, "license": "MIT", "impact": "Low"})
    return rows


def test_no_heading_only_catalog_pages(tmp_path) -> None:
    out = tmp_path / "big.pdf"
    generate_pdf({"results": _rows(260), "duration_of_scan": 1.0}, str(out))
    pages = _pdf_pages(out)
    lonely = []
    for number, text in enumerate(pages, start=1):
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if any("Findings Catalog (cont.)" in ln for ln in lines) and not any("GHSA-aaaa" in ln for ln in lines):
            lonely.append(number)
        if any(ln.strip().startswith("Packages with no known vulnerability") for ln in lines) and not any(
                "some-long-package" in ln for ln in lines):
            lonely.append(number)
    assert not lonely, lonely
    # three- and four-digit finding numbers are drawn on one line, never split as "10" / "0"
    joined = "\n".join(pages)
    assert re.search(r"(?m)^\s*100\b", joined) or "100 " in joined
    assert not re.search(r"(?m)^\s*10\s*\n\s*0\s*$", joined)


# ------------------------------------------------------------------------------------------------------ m-Q2-14
def test_vulnerability_title_names_the_advisory() -> None:
    row = {"title": "GHSA-5xjx-3w67-w9x9 in pypa/gh-action-pypi-publish release/v1 - unverified version",
           "vuln_id": "GHSA-5xjx-3w67-w9x9", "dependency": "pypa/gh-action-pypi-publish==release/v1",
           "inventory_only": False}
    assert _short_finding_title(row) == "GHSA-5xjx-3w67-w9x9 in pypa/gh-action-pypi-publish"
    inv = {"title": "Inventory: /x/y", "dependency": "a/b==1", "inventory_only": True}
    assert _short_finding_title(inv) == "Inventory: a/b"


# ------------------------------------------------------------------------------------------------------ minors
def test_verifier_names_what_it_verified() -> None:
    """m-Q2-9: one deployment key signs every team's files, so VERIFIED says whose scan, team and serial."""
    from backend.utilities.cbom_sources.bom_verify import subject_line, subject_of

    doc = {"serialNumber": "urn:uuid:3e1b6f0e-1111-4c2a-9a55-0d2c1f6b7a10",
           "metadata": {"properties": [{"name": "zs:scan_id", "value": "65"}, {"name": "zs:team_id", "value": "1"},
                                       {"name": "zs:scan_type", "value": "cbom"}]}}
    line = subject_line(subject_of(doc))
    assert line == ": cbom scan 65, team 1, serial urn:uuid:3e1b6f0e-1111-4c2a-9a55-0d2c1f6b7a10", line
    pack = {"format": "zeroshield-evidence-pack/1", "subject": {"kind": "cbom-run", "run_id": 58, "team_id": 1}}
    assert subject_line(subject_of(pack)) == ": cbom-run run 58, team 1"
    assert subject_line({}) == ""


def test_pack_compliance_flags_each_framework() -> None:
    """m-Q2-10: the pack's compliance.json says per framework whether it binds the team, nothing dropped."""
    compliance = {"cert_in_sbom": _fw(1, 0), "sebi_cscrf_sbom": _fw(1, 0), "disclaimer": "Advisory."}
    doc = bom_applicability.pack_document("sbom_sca", compliance,
                                          {"jurisdiction": "IN", "entity": "nbfc", "flags": []})
    assert doc["cert_in_sbom"]["applicable"] is True and doc["sebi_cscrf_sbom"]["applicable"] is False
    assert doc["applicability"]["not_applicable"] == [
        {"framework": "sebi_cscrf_sbom", "label": "SEBI CSCRF", "status": "not applicable"}]
    assert doc["disclaimer"] == "Advisory."


def test_code_scan_pack_carries_oscal() -> None:
    """m-Q2-11: the code scan's pack holds its OSCAL assessment results, as a Sources run's pack does."""
    import datetime as dt
    import json

    from backend.new_models import Scan
    from backend.routers.certin import _scan_oscal_bytes
    from backend.utilities.integrations import oscal as OSCAL

    scan = Scan(id=5, team_id=1, scan_type="cbom", title="a/b", scan_status="success",
                scan_data={"results": [{"algorithm_name": "MD5", "location": "a.py", "impact": "High",
                                        "finding_codes": ["WEAK_ALGORITHM"]}]},
                scan_metadata={"repo_url": "https://github.com/a/b", "branch": "main"},
                created_at=dt.datetime(2026, 12, 3), last_updated=dt.datetime(2026, 12, 3, 1))
    body = _scan_oscal_bytes(scan, {"jurisdiction": "IN", "entity": "nbfc", "flags": []})
    assert body is not None
    doc = json.loads(body)
    assert not OSCAL.validate(doc)
    assert doc["assessment-results"]["metadata"]["title"] == "ZeroShield CBOM code scan #5"


def test_platform_crypto_gets_no_package_url() -> None:
    """m-Q2-20: "pkg:maven/JCA/JCE" named a Maven group that does not exist; the runtime's own crypto has no purl."""
    from backend.utilities.cbom_sources.sbom_link import with_library_purls

    bom = {"components": [
        {"type": "library", "name": "JCA/JCE (javax.crypto)", "properties": [{"name": "crypto:language", "value": "java"}]},
        {"type": "library", "name": "hashlib (stdlib)", "properties": [{"name": "crypto:language", "value": "python"}]},
        {"type": "library", "name": "pyca/cryptography", "properties": [{"name": "crypto:language", "value": "python"}]}]}
    got = [c.get("purl") for c in with_library_purls(bom)["components"]]
    assert got == [None, None, "pkg:pypi/cryptography"]


def test_code_evidence_tabs_are_spaces() -> None:
    """m-Q2-20: a tab has no glyph in the PDF fonts."""
    from backend.utilities.pdf.report_branding import evidence_flowable

    flow = evidence_flowable("func f() {\n\tx448.ScalarMult(&o, &k, &u)\n}", getSampleStyleSheet()["Code"])
    text = "\n".join(flow.lines) if hasattr(flow, "lines") else str(flow)
    assert "\t" not in text and "    x448.ScalarMult" in text


def test_cbom_page_view_carries_the_rbi_paragraph() -> None:
    """m-Q2-20: the CBOM page shows the PDF's RBI paragraph where RBI binds the team."""
    view = bom_applicability.page_view("cbom", {"rbi_free_ai_protection": {}, "cert_in_cbom": {}},
                                       {"jurisdiction": "IN", "entity": "nbfc", "flags": []})
    assert view["rbi_note"].startswith("The RBI row is the code-scan engine's RBI FREE-AI protection mapping")
    sbom = bom_applicability.page_view("sbom_sca", {"cert_in_sbom": {}}, {"jurisdiction": "IN", "entity": "nbfc",
                                                                          "flags": []})
    assert "rbi_note" not in sbom


# ------------------------------------------------------------------------------------------------------ review M3
def test_rule_p_one_compliance_result_for_a_scan_stored_before_the_change(tmp_path) -> None:
    """Review 6185634361 M3: a scan stored under the old rules (no compliance model, old verdicts) shows one result on
    the page (API), in both PDF tables and in the pack's compliance.json."""
    import copy

    from backend.new_models import Scan
    from backend.utilities.compliance import sbom_compliance_model
    from backend.utilities.dashboard.scan_metadata import get_scan_metadata
    from tests.test_sbom_d4_pdf import ROWS, SBOM

    def counts(block: dict) -> tuple:
        return tuple(int(block.get(k) or 0) for k in ("pass", "fail", "not_bom_evidenceable"))

    # the old stored result: every NTIA element passed (what the earlier rules said), no model stamp
    stale = sbom_compliance_model.recompute({"results": ROWS, "sbom_json": SBOM})
    assert stale is not None
    old = copy.deepcopy(stale)
    for req in old["ntia_minimum_elements"]["requirements"]:
        req["verdict"] = "pass"
    old["ntia_minimum_elements"].update({"pass": 10, "fail": 0, "not_bom_evidenceable": 0, "na": 0})
    data = {"results": ROWS, "sbom_json": SBOM, "sbom_compliance": old}

    # API / page
    scan = Scan(id=71, team_id=1, scan_type="sbom_sca", title="pyjwt", scan_status="success",
                scan_data=copy.deepcopy(data), scan_metadata={})
    api = get_scan_metadata(scan_type="sbom_sca", scan=scan)["sbom_compliance"]
    assert counts(api["ntia_minimum_elements"]) != (10, 0, 0)
    assert counts(api["ntia_minimum_elements"]) == counts(stale["ntia_minimum_elements"])

    # pack: compliance.json is written from the refreshed data
    pack_data = copy.deepcopy(data)
    assert sbom_compliance_model.refresh(pack_data) is True
    assert pack_data[sbom_compliance_model.MODEL_KEY] == sbom_compliance_model.engine_model()
    for fw in ("ntia_minimum_elements", "cert_in_sbom"):
        assert counts(pack_data["sbom_compliance"][fw]) == counts(api[fw]), fw
    assert sbom_compliance_model.refresh(pack_data) is False  # current now: computed once

    # PDF: the framework table and the mapping table print the API's numbers
    out = tmp_path / "rulep.pdf"
    generate_pdf({**copy.deepcopy(data), "duration_of_scan": 1.0}, str(out))
    text = " ".join(" ".join(_pdf_pages(out)).split())
    p, f, n = counts(api["ntia_minimum_elements"])
    assert f"NTIA minimum elements {p} {f} {n}" in text, text[-3000:]
    assert f"NTIA Minimum Elements {p} {f} {n}" in text
