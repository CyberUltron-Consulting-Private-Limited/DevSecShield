"""Staging QA round 4, lane q2 (D3 code CBOM, D4 SBOM): the backend's fixes.

* B1 (Rule P): an SBOM's compliance verdicts are computed on the BOM the platform serves (after the backend derives
  suppliers), for a fresh scan as for an old one: NTIA-1, CERT-In T5 and SEBI supplier counts == the served BOM ==
  the PDF element table == the page's table == the pack's compliance.json.
* B2: an uploaded SBOM's supplier object is never served as its Python repr.
* B3: purl qualifiers (arch, upstream, distro) and subpath of an uploaded SBOM are kept in the export; matching works.
* NTIA PDF element table: NTIA-8 / NTIA-9 are recommended fields, not minimum elements.
* m4-1 one rounding rule (half up); m4-2 one licence count; m4-10 Go note only with Go modules; m4-11 the PDF
  headline of an unverified worst case; m4-12 locations are files; m-Q2-20 crypto asset total; m-Q2-12 ARIA /
  CAMELLIA quantum level; m4-9 one purl per package and advisory-id CVEs.
"""
from __future__ import annotations

import copy
import io
import json
import re
from pathlib import Path

import pypdf

from backend.new_models import Scan
from backend.utilities.compliance import sbom_compliance_model
from backend.utilities.compliance.certin_attest import bom_dict_from_scan_data, recompute_compliance_for_scan
from backend.utilities.compliance.sbom_minimum_elements import minimum_elements
from backend.utilities.dashboard.scan_metadata import get_scan_metadata
from backend.utilities.pdf.sbom_sca_pdf import generate_pdf

FIXTURES = Path(__file__).parent / "fixtures" / "sbom_stg4_q2"


def _pdf_text(path: Path) -> str:
    reader = pypdf.PdfReader(io.BytesIO(path.read_bytes()))
    return " ".join(" ".join((page.extract_text() or "") for page in reader.pages).split())


def _req(compliance: dict, framework: str, needle: str) -> dict:
    return next(r for r in compliance[framework]["requirements"] if needle in r["id"])


def _count(text: str) -> tuple[int, int]:
    m = re.search(r"(\d+)/(\d+)", text)
    assert m, text
    return int(m.group(1)), int(m.group(2))


# ------------------------------------------------------------------------------------------------------------- B1
ROOT = "pkg:npm/app@1.0.0"
NPM_SCOPED = "pkg:npm/%40babel/core@7.24.0"
MAVEN = "pkg:maven/org.apache.commons/commons-lang3@3.12.0"
LODASH = "pkg:npm/lodash@4.17.21"
# the worker's document: no supplier on any component (the backend derives the npm scope and the Maven group)
WORKER_BOM = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
    "metadata": {
        "timestamp": "2026-12-04T10:00:00Z",
        "component": {"type": "application", "name": "app", "version": "1.0.0", "bom-ref": ROOT},
        "properties": [{"name": "dss:registry", "value": "off"}, {"name": "dss:dependency_graph", "value": "declared"}],
    },
    "components": [
        {"type": "library", "name": "core", "version": "7.24.0", "purl": NPM_SCOPED, "bom-ref": NPM_SCOPED,
         "licenses": [{"license": {"id": "MIT"}}]},
        {"type": "library", "name": "commons-lang3", "version": "3.12.0", "purl": MAVEN, "bom-ref": MAVEN,
         "licenses": [{"license": {"id": "Apache-2.0"}}]},
        {"type": "library", "name": "lodash", "version": "4.17.21", "purl": LODASH, "bom-ref": LODASH,
         "licenses": [{"license": {"id": "MIT"}}]},
    ],
    "dependencies": [{"ref": ROOT, "dependsOn": [NPM_SCOPED, MAVEN, LODASH]},
                     {"ref": NPM_SCOPED, "dependsOn": []}, {"ref": MAVEN, "dependsOn": []},
                     {"ref": LODASH, "dependsOn": []}],
}


def _fresh_scan_data() -> dict:
    """What the worker stores: verdicts computed on its own BOM, stamped with today's model, no served-BOM digest."""
    data = {"results": [], "sbom_json": copy.deepcopy(WORKER_BOM)}
    data["sbom_compliance"] = sbom_compliance_model.recompute(data, copy.deepcopy(WORKER_BOM))
    data[sbom_compliance_model.MODEL_KEY] = sbom_compliance_model.engine_model()
    return data


def _supplier_counts(compliance: dict) -> tuple[int, int, int]:
    """(NTIA-1 with a supplier, CERT-In T5 lacking one, SEBI lacking one)."""
    ntia = _count(_req(compliance, "ntia_minimum_elements", "NTIA-1")["evidence"])[0]
    certin = _count(_req(compliance, "cert_in_sbom", "T5-Component-Supplier")["evidence"])[0]
    sebi = _count(_req(compliance, "sebi_cscrf_sbom", "-sup")["evidence"])[0]
    return ntia, certin, sebi


def test_b1_fresh_scan_is_judged_on_the_served_bom(tmp_path) -> None:
    data = _fresh_scan_data()
    # the worker said no component has a supplier
    assert _supplier_counts(data["sbom_compliance"]) == (0, 3, 3)

    served = bom_dict_from_scan_data("sbom_sca", data)
    element = next(r for r in minimum_elements(served)["rows"] if r["ntia"] == "NTIA-1")
    assert (element["present"], element["total"]) == (2, 3)  # @babel and org.apache.commons
    expected = (2, 1, 1)

    # page (API): verdicts and the table it draws from the served BOM
    scan = Scan(id=107, team_id=1, scan_type="sbom_sca", title="fresh", scan_status="success",
                scan_data=copy.deepcopy(data), scan_metadata={})
    meta = get_scan_metadata(scan_type="sbom_sca", scan=scan)
    assert _supplier_counts(meta["sbom_compliance"]) == expected
    ui_rows = [c for c in meta["sbom_json"]["components"] if (c.get("supplier") or {}).get("name")]
    assert len(ui_rows) == 2

    # pack: compliance.json is written from the refreshed data, which records the digest of the BOM it judged
    pack = copy.deepcopy(data)
    assert sbom_compliance_model.refresh(pack) is True
    assert _supplier_counts(pack["sbom_compliance"]) == expected
    assert pack[sbom_compliance_model.DIGEST_KEY] == sbom_compliance_model.served_digest(served)
    assert sbom_compliance_model.refresh(pack) is False  # computed once

    # PDF: the element table and the framework table read the same file
    out = tmp_path / "b1.pdf"
    generate_pdf({**copy.deepcopy(data), "duration_of_scan": 1.0}, str(out))
    text = _pdf_text(out)
    assert "Supplier name NTIA-1 T5-Component-Supplier 2/3" in text, text[-4000:]
    api_ntia = meta["sbom_compliance"]["ntia_minimum_elements"]
    assert f"NTIA minimum elements {api_ntia['pass']} {api_ntia['fail']}" in text


def test_b1_a_stored_result_on_another_bom_is_not_current() -> None:
    data = _fresh_scan_data()
    assert sbom_compliance_model.refresh(data) is True
    assert sbom_compliance_model.is_current(data) is True
    # the served document changes (a component added): the stored verdicts no longer describe it
    data["sbom_json"]["components"].append({"type": "library", "name": "left-pad", "version": "1.3.0",
                                            "purl": "pkg:npm/left-pad@1.3.0", "bom-ref": "pkg:npm/left-pad@1.3.0"})
    assert sbom_compliance_model.is_current(data) is False
    assert sbom_compliance_model.current(data)["ntia_minimum_elements"]["requirements"][0]["evidence"].count("/4")


def test_b1_digest_ignores_verdict_stamps_subject_and_timestamp() -> None:
    data = _fresh_scan_data()
    one = bom_dict_from_scan_data("sbom_sca", data, subject_name="acme/app")
    two = bom_dict_from_scan_data("sbom_sca", data, subject_name=None)
    assert sbom_compliance_model.served_digest(one) == sbom_compliance_model.served_digest(two)
    stamped = copy.deepcopy(one)
    stamped["metadata"]["properties"][0]["value"] = "pass" if one["metadata"]["properties"][0]["value"] == "fail" \
        else "fail"
    stamped["metadata"]["properties"].append({"name": "zs:scan_id", "value": "7"})
    assert sbom_compliance_model.served_digest(stamped) == sbom_compliance_model.served_digest(one)


def test_b1_attestation_recompute_is_judged_on_the_served_bom() -> None:
    data = _fresh_scan_data()
    out = recompute_compliance_for_scan("sbom_sca", data, {})
    assert _supplier_counts(out["sbom_compliance"]) == (2, 1, 1)
    assert sbom_compliance_model.is_current(out) is True


# ---------------------------------------------------------------------------------------------------------- B2 / B3
def _uploaded(name: str) -> dict:
    """A scan of an uploaded SBOM as the worker stores it: the uploaded components (qualifiers kept) and one Grype
    row per advisory (Grype names the package without qualifiers)."""
    doc = json.loads((FIXTURES / name).read_text())
    comps = [c for c in doc["components"] if c.get("purl")]
    first = comps[1]
    bare = first["purl"].split("?", 1)[0]
    rows = [{"title": f"CVE-2024-6387 in {first['name']}", "vuln_id": "CVE-2024-6387",
             "dependency": f"{first['name']}=={first['version']}",
             "purl": bare, "impact": "High", "detected_by": "grype", "cves": {"CVE-2024-6387": "regreSSHion"},
             "fix_state": "fixed", "suggested_fix": "Upgrade."}]
    # what a scan stored before the worker fix (B2) holds: the supplier object's repr in the inventory row
    rows += [{"dependency": f"{c['name']}=={c['version']}", "purl": c["purl"], "inventory_only": True,
              "impact": "Low", "supplier": "{'name': 'Example Org'}"} for c in comps]
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {**doc["metadata"], "properties": [{"name": "dss:registry", "value": "off"}]},
           "components": [{k: v for k, v in c.items() if k != "supplier"} for c in doc["components"]]}
    return {"results": rows, "sbom_json": bom}, comps


def test_b2_a_supplier_object_is_never_served_as_its_repr() -> None:
    for name in ("debian12.cdx.json", "alpine319.cdx.json"):
        data, _ = _uploaded(name)
        served = bom_dict_from_scan_data("sbom_sca", data)
        suppliers = [c.get("supplier") for c in served["components"] if c.get("supplier")]
        # the inventory rows name the supplier object's name; the vulnerable package's worst row (Grype's) names
        # none, so its purl namespace does
        assert suppliers.count({"name": "Example Org"}) == len(suppliers) - 1, suppliers
        assert "{'name'" not in json.dumps(served) and "{\"name\"" not in json.dumps(suppliers).replace(
            '{"name": "', "")


def test_b3_purl_qualifiers_are_kept_and_matching_still_works() -> None:
    from backend.utilities.compliance.cert_in.vex import build_vex

    for name in ("debian12.cdx.json", "alpine319.cdx.json"):
        data, comps = _uploaded(name)
        served = bom_dict_from_scan_data("sbom_sca", data)
        by_ref = {c["bom-ref"]: c for c in served["components"]}
        for comp in comps:
            bare = comp["purl"].split("?", 1)[0]
            assert by_ref[bare]["purl"] == comp["purl"], (name, by_ref[bare]["purl"])  # arch, upstream, distro kept
        vulnerable = comps[1]["purl"].split("?", 1)[0]
        assert any(p["value"] == "fail" for p in by_ref[vulnerable]["properties"] if p["name"] == "dss:compliance")
        vulns = served.get("vulnerabilities") or []
        assert [a["ref"] for v in vulns for a in v["affects"]] == [vulnerable]
        vex = build_vex(bom=served, findings=data["results"])
        assert all(a["ref"].endswith(vulnerable.replace("/", "%2F").replace("@", "%40").replace(":", "%3A"))
                   or vulnerable in a["ref"] for v in vex["vulnerabilities"] for a in v["affects"])


def test_b3_subpath_is_kept_and_not_part_of_the_identity() -> None:
    from backend.utilities.compliance.sbom_identity import parse_pkg

    purl = "pkg:golang/github.com/acme/mono@v1.2.0#tools/cli"
    assert parse_pkg(purl=purl).purl == "pkg:golang/github.com/acme/mono@v1.2.0"
    data = {"results": [], "sbom_json": {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                         "metadata": {"properties": [{"name": "dss:registry", "value": "off"}]},
                                         "components": [{"type": "library", "name": "mono", "version": "v1.2.0",
                                                         "purl": purl}]}}
    comp = bom_dict_from_scan_data("sbom_sca", data)["components"][0]
    assert comp["purl"] == purl and comp["bom-ref"] == "pkg:golang/github.com/acme/mono@v1.2.0"


# ------------------------------------------------------------------------------------------------- NTIA-8/9, m4-3
def test_ntia_recommended_fields_in_the_pdf_element_table_and_ntia10_outside_the_score(tmp_path) -> None:
    data = _fresh_scan_data()
    out = tmp_path / "ntia.pdf"
    generate_pdf({**copy.deepcopy(data), "duration_of_scan": 1.0}, str(out))
    text = _pdf_text(out)
    for element, ntia in (("Hash / checksum (when known)", "NTIA-8"), ("Licence", "NTIA-9")):
        row = re.search(rf"{re.escape(element)} {ntia} \S+ \d+/\d+ (.{{0,80}})", text)
        assert row and row.group(1).startswith("NTIA: Recommended (not a minimum element)"), (element, text[-3000:])
    compliance = sbom_compliance_model.current(data)
    ntia10 = _req(compliance, "ntia_minimum_elements", "NTIA-10")
    assert ntia10["verdict"] == "na" and ntia10["evidence"].startswith("Not a minimum element")


# ---------------------------------------------------------------------------------------------------------- m4-1
def test_m4_1_pdf_percentages_round_half_up() -> None:
    from backend.utilities.pdf.percent import pct_half_up, pct_text

    assert pct_half_up(0.625) == 63  # round() said 62
    assert pct_half_up(0.285) == 29
    assert pct_half_up(0.615) == 62 and pct_half_up(1) == 100 and pct_half_up(0) == 0
    assert pct_text(None) == "n/a" and pct_text(0.625) == "63%"
    for path in ("sbom_sca_pdf.py", "rbi_compliance_pdf.py", "certin_compliance_pdf.py", "ai_bom_pdf.py"):
        src = (Path(__file__).parents[1] / "utilities" / "pdf" / path).read_text()
        assert "round(float(cov) * 100)" not in src, path


# ---------------------------------------------------------------------------------------------- m4-2 / m4-10
def test_m4_2_one_licence_count_and_m4_10_go_note_only_with_go() -> None:
    from backend.utilities.dashboard.sbom_rows import component_licence_categories

    bom = copy.deepcopy(WORKER_BOM)
    bom["components"][2].pop("licenses")
    # a curated licence the backend adds at serve time (pypa/* Actions are MIT): the worker counted 2, the file has 3
    bom["components"].append({"type": "library", "name": "pypa/gh-action-pypi-publish", "version": "v1.12.4",
                              "purl": "pkg:github/pypa/gh-action-pypi-publish@v1.12.4"})
    bom["metadata"]["properties"] += [
        {"name": "dss:licence_coverage", "value": "2/4"}, {"name": "dss:hash_coverage", "value": "0/4"},
        {"name": "dss:coverage_note", "value": "Go standard library advisories (the toolchain named by a go.mod 'go' "
                                               "directive) are not matched: Grype reads module dependencies only. 2 of "
                                               "4 components have no licence and 4 no hash; licence-risk checks report "
                                               "those components as not assessed"}]
    data = {"results": [], "sbom_json": bom}
    served = bom_dict_from_scan_data("sbom_sca", data)
    props = {p["name"]: p["value"] for p in served["metadata"]["properties"]}
    licensed = next(r for r in minimum_elements(served)["rows"] if r["ntia"] == "NTIA-9")["present"]
    assert licensed == 3 and props["dss:licence_coverage"] == "3/4"
    assert props["dss:coverage_note"].startswith("1 of 4 components have no licence and 4 no hash")
    assert "Go standard library" not in props["dss:coverage_note"]  # no Go module in this SBOM
    ntia9 = _req(sbom_compliance_model.current(data, served), "ntia_minimum_elements", "NTIA-9")
    assert "3/4" in ntia9["evidence"]
    categories = component_licence_categories(data)
    assert len(categories) == 4 and categories.count("not_declared") == 1  # the chart: 3 declared, 1 not

    go = copy.deepcopy(data)
    go["sbom_json"]["components"].append({"type": "library", "name": "github.com/acme/x", "version": "v1.0.0",
                                          "purl": "pkg:golang/github.com/acme/x@v1.0.0"})
    note = {p["name"]: p["value"] for p in
            bom_dict_from_scan_data("sbom_sca", go)["metadata"]["properties"]}["dss:coverage_note"]
    assert note.startswith("Go standard library advisories")


# ---------------------------------------------------------------------------------------------- m4-11 / m4-12
def test_m4_11_unverified_headline_and_m4_12_locations_are_files(tmp_path) -> None:
    bom = copy.deepcopy(WORKER_BOM)
    bom["components"][2]["evidence"] = {"occurrences": [{"location": "/package-lock.json"}]}
    rows = [{"title": "GHSA-35jh-r3h4-6jhm in lodash ≥ 4.17.21 (range ^4.17.21) - unverified version",
             "dependency": "lodash==4.17.21", "purl": LODASH, "impact": "Critical", "detected_by": "grype",
             "version_guessed_from": "^4.17.21", "cves": {"CVE-2021-23337": "command injection"}}]
    out = tmp_path / "unverified.pdf"
    generate_pdf({"results": rows, "sbom_json": bom, "duration_of_scan": 1.0}, str(out))
    reader = pypdf.PdfReader(io.BytesIO(out.read_bytes()))
    first = " ".join((reader.pages[0].extract_text() or "").split()) + " " + \
        " ".join((reader.pages[1].extract_text() or "").split())
    assert "Unverified · worst case F" in first
    assert re.search(r"\b\d+ of 100 · worst case of the unverified findings", first)
    assert not re.search(r"Risk score F \d+", first)
    text = _pdf_text(out)
    assert "package-lock.json" in text  # where lodash was found, not "lodash==4.17.21" in the Location column


# -------------------------------------------------------------------------------------------------------- m-Q2-20
def test_m_q2_20_crypto_assets_are_the_boms_cryptographic_assets() -> None:
    from backend.utilities.cbom_sources.cbom_metrics import summarize_code_rows

    rows = [{"title": "AES", "asset_type": "algorithm", "finding_codes": []},
            {"title": "key", "asset_type": "related-crypto-material", "finding_codes": ["HARDCODED_KEY"]},
            {"title": "tls_endpoint:java.trust_manager_noop", "asset_type": None,
             "finding_codes": ["TLS_VERIFICATION_DISABLED"]},
            {"title": "pyjwt@2.8.0", "asset_type": None, "finding_codes": ["VULNERABLE_CRYPTO_LIBRARY"]},
            {"title": "legacy row", "algorithm_type": "hash"}]
    summary = summarize_code_rows(rows)
    assert summary.rows == 5 and summary.crypto_assets == 3


# -------------------------------------------------------------------------------------------------------- m-Q2-12
def test_m_q2_12_aria_and_camellia_have_a_quantum_level() -> None:
    from backend.utilities.cbom_sources.cdx_algorithm import describe

    assert describe("CAMELLIA256-SHA")["nistQuantumSecurityLevel"] == 5
    assert describe("ARIA128-GCM-SHA256") == {**describe("ARIA128-GCM-SHA256"), "nistQuantumSecurityLevel": 1,
                                              "classicalSecurityLevel": 128, "primitive": "ae"}
    assert describe("CAMELLIA", key_size=192)["nistQuantumSecurityLevel"] == 3


# ----------------------------------------------------------------------------------------------------------- m4-9
def test_m4_9_one_purl_per_package_and_advisory_id_cves() -> None:
    from backend.utilities.cbom_sources.kb_remediation import explain
    from backend.utilities.cbom_sources.sbom_link import with_library_purls

    bom = {"components": [
        {"type": "library", "bom-ref": "crypto-advisory-pypi-pyjwt-2-8-0", "name": "pyjwt@2.8.0",
         "properties": [{"name": "crypto:ecosystem", "value": "pypi"},
                        {"name": "crypto:libraryRef", "value": "crypto-lib-pyjwt"}]},
        {"type": "library", "bom-ref": "crypto-lib-pyjwt", "name": "PyJWT", "version": "2.8.0",
         "properties": [{"name": "crypto:ecosystem", "value": "pypi"}]},
        {"type": "library", "bom-ref": "crypto-advisory-pypi-cryptography-41-0-0", "name": "cryptography@41.0.0",
         "properties": [{"name": "crypto:ecosystem", "value": "pypi"},
                        {"name": "crypto:libraryRef", "value": "crypto-lib-cryptography"}]},
        {"type": "library", "bom-ref": "crypto-lib-cryptography", "name": "cryptography",
         "properties": [{"name": "crypto:ecosystem", "value": "pypi"}]}]}
    purls = [c.get("purl") for c in with_library_purls(bom)["components"]]
    assert purls[0] is None and purls[1].lower() == "pkg:pypi/pyjwt@2.8.0"  # one package, one purl
    assert purls[2] == "pkg:pypi/cryptography@41.0.0"  # the library row names no version: the pin keeps its purl

    finding = {"title": "pyjwt@2.8.0", "finding_codes": ["VULNERABLE_CRYPTO_LIBRARY"],
               "advisory_ids": ["CVE-2025-45768"],
               "description": "pyjwt 2.8.0 matches CVE-2025-45768: ... bypassing the CVE-2022-29217 guard"}
    cves = [c["id"] for e in explain(finding, team=None) for c in e["cves"]]
    assert "CVE-2025-45768" in cves and "CVE-2022-29217" not in cves


# ------------------------------------------------------------------------ review 6235148256, ruling (a)
def test_ruling_a_a_distribution_supplies_its_packages_in_one_rule() -> None:
    """The served file, the element table and NTIA-1 / CERT-In T5 / SEBI agree: a deb / apk package's supplier is the
    distribution its purl names (or its declared supplier); a language registry is never one."""
    from aibom.sbom import compliance as engine

    from backend.utilities.compliance import sbom_supplier
    from backend.utilities.compliance.sbom_cyclonedx import _supplier

    assert set(engine.REGISTRY_NAMES) == set(sbom_supplier.REGISTRY_NAMES)
    assert set(engine.DISTRO_TYPES) == set(sbom_supplier.DISTRO_TYPES)
    assert _supplier({"purl": "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64"}, None) == {"name": "debian"}
    assert _supplier({"purl": "pkg:apk/alpine/musl@1.2.4-r4"}, None) == {"name": "alpine"}
    assert _supplier({"purl": "pkg:rpm/redhat/openssl@3.0.7", "supplier": {"name": "Red Hat, Inc."}},
                     None) == {"name": "Red Hat, Inc."}
    assert _supplier({"purl": "pkg:deb/debian/tzdata@2023c-5", "properties": [
        {"name": "syft:metadata:maintainer", "value": "GNU Libc Maintainers <debian-glibc@lists.debian.org>"}]},
        None) == {"name": "GNU Libc Maintainers"}
    for registry in ("pkg:pypi/requests@2.31.0", "pkg:npm/lodash@4.17.21"):
        assert _supplier({"purl": registry, "supplier": {"name": "PyPI"}}, None) is None

    for name, count in (("debian12.cdx.json", 5), ("alpine319.cdx.json", 4)):
        doc = json.loads((FIXTURES / name).read_text())
        data = {"results": [], "sbom_json": {**doc, "metadata": {**doc["metadata"], "properties": [
            {"name": "dss:registry", "value": "off"}]}}}
        served = bom_dict_from_scan_data("sbom_sca", data)
        element = next(r for r in minimum_elements(served)["rows"] if r["ntia"] == "NTIA-1")
        assert element["present"] == count, (name, element)
        verdicts = sbom_compliance_model.current(data, served)
        assert _count(_req(verdicts, "ntia_minimum_elements", "NTIA-1")["evidence"]) == (count, element["total"])
        lacking = element["total"] - count
        assert _count(_req(verdicts, "cert_in_sbom", "T5-Component-Supplier")["evidence"])[0] == lacking
