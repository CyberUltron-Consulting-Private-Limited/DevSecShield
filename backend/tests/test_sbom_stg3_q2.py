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
