"""CVSS v3.1 matches FIRST's equation, and a finding never borrows a class-CVE score."""
from decimal import Decimal

import pytest

from backend.utilities.cvss.assess import attach_cvss, score_finding
from backend.utilities.cvss.v31 import (
    CvssError,
    base_score,
    parse_vector,
    roundup,
    score_vector,
)

# FIRST qualitative examples and the NVD calculator. The base equation is the same in v3.0 and v3.1.
_FIRST = {
    # Shellshock, CVE-2014-6271, FIRST examples document section 10.
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
    # Heartbleed-shaped: network, low complexity, confidentiality only. FIRST section 9 is 7.5.
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
    # SHA-1 class shape, scored from the metrics, not copied as this asset's CVE score.
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9,
    # CVE-2008-5161's stored vector. The equation, not the stored 3.7, is the authority.
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N": 3.7,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N": 9.1,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H": 8.8,
    "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H": 9.9,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
    "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.8,
    "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 6.8,
}


@pytest.mark.parametrize("vector,score", sorted(_FIRST.items()))
def test_first_base_scores(vector, score):
    got = score_vector(vector)
    assert got["score"] == score
    assert got["rating"] == (
        "None" if score == 0 else "Low" if score <= 3.9 else "Medium" if score <= 6.9 else "High" if score <= 8.9 else "Critical"
    )
    assert str(got["vector"]).startswith("CVSS:3.1/")


def test_roundup_appendix_a():
    assert float(roundup(Decimal("4.02"))) == 4.1
    assert float(roundup(Decimal("4.00"))) == 4.0
    assert float(roundup(Decimal("9.7601"))) == 9.8


def test_metric_order_does_not_matter_and_v2_is_rejected():
    shuffled = score_vector("CVSS:3.1/C:H/I:H/A:H/S:U/UI:N/PR:N/AC:L/AV:N")
    assert shuffled["score"] == 9.8
    with pytest.raises(CvssError):
        parse_vector("AV:N/AC:M/Au:N/C:P/I:N/A:N")
    with pytest.raises(CvssError):
        parse_vector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")


def test_exploit_maturity_high_does_not_raise_the_base_score():
    base = score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    kev = score_vector(base["vector"], exploit_maturity="H")
    assert kev["score"] == base["score"] == 9.8
    assert kev["vector"].endswith("/E:H")
    unproven = score_vector(base["vector"], exploit_maturity="U")
    assert unproven["score"] == 9.0  # Roundup(9.8 * 0.91) = Roundup(8.918) = 9.0


def test_scope_changed_privileges_use_the_changed_weight():
    metrics = parse_vector("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")
    assert base_score(metrics) == 9.9


def test_md5_class_cve_is_not_the_asset_score():
    view = score_finding("cbom", {
        "impact": "High",
        "finding_codes": ["WEAK_ALGORITHM"],
        "algorithm_name": "MD5",
        "cves": ["CVE-2004-2761"],
    })
    assert view["kind"] == "assessment"
    assert view["cve"] is None
    assert view["score"] != 9.8
    assert view["score"] == 7.5
    assert "CVE-2004-2761" in view["reason"]
    assert "not a CVSS score for this asset" in view["reason"]
    assert view["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"


def test_quantum_assessment_states_why_no_published_score_exists():
    view = score_finding("cbom", {
        "impact": "Medium",
        "finding_codes": ["QUANTUM_VULNERABLE"],
        "algorithm_name": "RSA-2048",
        "primitive": "pke",
        "quantum_vulnerable": True,
    })
    assert view["kind"] == "assessment"
    assert view["applicable"] is True
    assert "future cryptanalytic computer" in view["reason"]
    assert view["vector"] == "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    assert view["rating"] == "High"
    assert view["score"] == 7.4


def test_confirmed_library_cve_uses_the_stored_vector_and_names_no_fake_publisher():
    view = score_finding("cbom", {
        "impact": "High",
        "finding_codes": ["VULNERABLE_CRYPTO_LIBRARY"],
        "cves": ["CVE-2008-5161"],
    })
    assert view["kind"] == "published"
    assert view["cve"] == "CVE-2008-5161"
    assert view["publisher"] is None
    assert view["score"] == 3.7
    assert "does not say whether the CNA, NVD, or CISA ADP" in view["note"]


def test_a_class_cve_vector_without_its_own_id_is_not_published():
    view = score_finding("cbom", {
        "impact": "High",
        "finding_codes": ["WEAK_ALGORITHM"],
        "algorithm_name": "MD5",
        "cves": ["CVE-2004-2761"],
        "cvss_scores": [{"source": "NVD", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    })
    assert view["kind"] == "assessment"
    assert view["score"] != 9.8
    assert view["cve"] is None


def test_vendor_and_kev_labels_are_not_treated_as_cna_or_cisa_adp():
    view = score_finding("sbom_sca", {
        "impact": "High",
        "vuln_id": "CVE-2008-5161",
        "cvss_scores": [{"cve": "CVE-2008-5161", "source": "vendor", "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N"}],
    })
    assert view["kind"] == "published"
    assert view["publisher"] is None
    kev = score_finding("sbom_sca", {
        "impact": "High",
        "vuln_id": "CVE-2008-5161",
        "cvss_source": "CISA-KEV",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    })
    assert kev["publisher"] is None


def test_cna_beats_nvd_and_they_are_not_averaged():
    view = score_finding("sbom_sca", {
        "impact": "High",
        "vuln_id": "CVE-2024-0001",
        "cvss_scores": [
            {"cve": "CVE-2024-0001", "source": "NVD", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},
            {"cve": "CVE-2024-0001", "source": "CNA", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
        ],
    })
    assert view["publisher"] == "CNA"
    assert view["score"] == 9.8


def test_guessed_version_does_not_inherit_a_published_score():
    view = score_finding("sbom_sca", {
        "impact": "High",
        "vuln_id": "CVE-2008-5161",
        "version_guessed_from": "requirements.txt",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
    })
    assert view["kind"] == "assessment"
    assert view["cve"] is None
    assert "inferred from a range" in view["reason"]


def test_known_exploited_keeps_the_base_number():
    view = score_finding("sbom_sca", {
        "impact": "Critical",
        "vuln_id": "CVE-2008-5161",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_source": "NVD",
        "known_exploited": True,
    })
    assert view["publisher"] == "NVD"
    assert view["exploit_maturity"] == "High"
    assert view["score"] == 3.7
    assert view["vector"].endswith("/E:H")


def test_clean_inventory_is_not_a_scored_finding():
    view = score_finding("cbom", {"finding_codes": [], "impact": None, "algorithm_name": "AES-256-GCM"})
    assert view["applicable"] is False
    assert view["score"] == 0.0
    out = {"impact": None, "risk_score": 9}
    attach_cvss("cbom", {"finding_codes": [], "algorithm_name": "AES-256-GCM"}, out)
    assert out["risk_score"] == 0.0
    assert out["impact"] is None


def test_sast_without_a_cve_is_an_assessment_from_the_cwe():
    out = {}
    attach_cvss("sast", {"impact": "High", "title": "SQLi", "cwe": ["CWE-89"]}, out)
    assert out["impact"] == "Critical"
    assert out["risk_score"] == 9.8
    assert out["cvss"]["kind"] == "assessment"
    assert "SQL injection" in out["cvss"]["reason"]
    assert out["cvss"]["vector"].startswith("CVSS:3.1/")
