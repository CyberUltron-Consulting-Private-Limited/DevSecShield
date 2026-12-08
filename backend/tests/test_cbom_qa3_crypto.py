"""Pre-staging QA 3 (local stack 3, 1 Dec 2026), fix lane B: TLS grade, run CBOM, RBI basis, D8 register.

* N2: an endpoint whose weak-class probe found an anonymous suite accepted (``weak_ciphers_accepted``) was graded
  "T (if trusted: B)", score 97: the grade read only the enumerated and negotiated suites. The SSL Labs caps read
  every suite the server was seen to accept, and an F is shown as F (SSL Labs uses T only for a server that is
  otherwise well configured).
"""
from __future__ import annotations

import datetime as dt
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cbom_sources_api as SOURCES_API  # noqa: E402

from backend.utilities.cbom_sources import network_estate as NE  # noqa: E402

# the shared SQLite + real-router fixtures, registered without a module-level name the test parameters shadow
globals().update(api=SOURCES_API.api, world=SOURCES_API.world)

DAY = dt.date(2026, 11, 30)

# api/run3-assets.json, asset 516 (the QA endpoint), as the light probe recorded it: no per-version enumeration
QA_516 = {
    "protocol_label": "HTTPS", "service": "tls", "mode": "full",
    "negotiated_version": "TLSv1.3", "negotiated_cipher": "TLS_AES_256_GCM_SHA384", "negotiated_group": "X25519",
    "chain_length": 1,
    "leaf": {"subject": "CN=x1-tls.lab.test", "issuer": "CN=x1-tls.lab.test", "not_after": "2026-12-30T14:20:41Z",
             "key_alg": "RSA", "key_size": 1024, "sig_alg": "sha1WithRSAEncryption", "self_signed": True},
    "versions": {"SSLv3": False, "TLSv1.0": False, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
    "weak_ciphers_accepted": {"obsolete": ["TLS_ECDH_anon_WITH_AES_128_CBC_SHA"],
                              "static_rsa": ["TLS_RSA_WITH_AES_128_GCM_SHA256"]},
    "weak_cipher_probe_version": "TLSv1.2", "tls": True,
}

GOOD_LEAF = {"subject": "CN=pay.bank.example", "issuer": "CN=Bank Issuing CA", "not_after": "2030-01-01T00:00:00Z",
             "key_alg": "RSA", "key_size": 2048, "sig_alg": "sha256WithRSAEncryption", "self_signed": False}


def _light(weak: dict, leaf: dict | None = None, probe: str = "TLSv1.2") -> dict:
    return {"service": "tls", "tls": True, "negotiated_version": "TLSv1.3",
            "negotiated_cipher": "TLS_AES_256_GCM_SHA384", "negotiated_group": "X25519",
            "versions": {"TLSv1.0": False, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
            "leaf": dict(leaf or GOOD_LEAF), "weak_ciphers_accepted": weak, "weak_cipher_probe_version": probe}


def test_qa_endpoint_with_an_anonymous_suite_is_f_with_the_reason() -> None:
    grade = NE.grade_tls(QA_516, DAY)
    assert grade.letter == "F", grade
    assert grade.text == "F"
    assert "NULL, EXPORT or anonymous suite accepted" in grade.caps
    assert "self-signed leaf certificate" in grade.caps  # the trust issue is still a stated reason


@pytest.mark.parametrize("suite,reason", [
    ("TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "NULL, EXPORT or anonymous suite accepted"),
    ("ADH-AES256-GCM-SHA384", "NULL, EXPORT or anonymous suite accepted"),
    ("TLS_RSA_WITH_NULL_SHA256", "NULL, EXPORT or anonymous suite accepted"),
    ("EXP-RC4-MD5", "NULL, EXPORT or anonymous suite accepted"),
])
def test_weak_probe_suites_reach_the_f_caps(suite: str, reason: str) -> None:
    grade = NE.grade_tls(_light({"obsolete": [suite]}), DAY)
    assert grade.letter == "F", (suite, grade)
    assert reason in grade.caps


def test_weak_probe_rc4_and_3des_with_tls12_cap_at_c() -> None:
    rc4 = NE.grade_tls(_light({"rc4": ["TLS_RSA_WITH_RC4_128_SHA"]}), DAY)
    assert rc4.letter == "C" and "RC4 accepted with TLS 1.1 or later" in rc4.caps, rc4
    tdes = NE.grade_tls(_light({"3des": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]}), DAY)
    assert tdes.letter == "C", tdes
    assert "3DES or another 64-bit block cipher accepted with TLS 1.1 or later" in tdes.caps


def test_untrusted_but_otherwise_well_configured_is_still_t() -> None:
    leaf = {**GOOD_LEAF, "self_signed": True, "issuer": GOOD_LEAF["subject"]}
    grade = NE.grade_tls(_light({}, leaf), DAY)
    assert grade.letter == "T" and grade.untrusted_letter not in ("F", ""), grade


def test_record_and_d7_show_f() -> None:
    rec = NE.grade_tls(QA_516, DAY).record()
    assert rec["grade"] == "F" and rec["letter"] == "F"
    assert rec["if_trusted"] is None


# ------------------------------------------------------------------------------------------------ N6 run CBOM content
# The run CBOM said little: 7 of 75 algorithms with nistQuantumSecurityLevel, 4 OIDs, no key -> algorithm or
# protocol -> suite algorithm links. Every algorithm the run names is described as the code-scan CBOM describes it.
N6_ASSETS = [
    {"type": "tls_endpoint", "target": "10.20.0.1", "location": "10.20.0.1:443", "name": "HTTPS 10.20.0.1:443",
     "facts": {"service": "tls", "tls": True, "versions": {"TLSv1.2": True, "TLSv1.3": True},
               "negotiated_version": "TLSv1.3", "negotiated_cipher": "TLS_AES_256_GCM_SHA384",
               "cipher_suites": {"TLSv1.2": [{"name": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}],
                                 "TLSv1.3": [{"name": "TLS_AES_256_GCM_SHA384"}]}}},
    {"type": "kms_key", "target": "aws", "location": "arn:aws:kms:ap-south-1:111122223333:key/sym",
     "algorithm": "SYMMETRIC_DEFAULT", "key_size": 256,
     "facts": {"key_spec": "SYMMETRIC_DEFAULT", "key_manager": "CUSTOMER", "key_state": "Enabled"}},
    {"type": "kms_key", "target": "aws", "location": "arn:aws:kms:ap-south-1:111122223333:key/rsa",
     "algorithm": "RSA_2048", "key_size": 2048,
     "facts": {"key_spec": "RSA_2048", "key_manager": "CUSTOMER", "key_state": "Enabled", "key_usage": "SIGN_VERIFY"}},
    {"type": "storage_encryption", "target": "aws", "location": "arn:aws:s3:::payments-ledger",
     "name": "payments-ledger", "facts": {"encrypted": True, "sse_algorithm": "AES256", "resource": "S3 bucket"}},
    {"type": "disk_encryption", "target": "10.20.0.3", "location": "/dev/sdb1", "name": "data_crypt",
     "algorithm": "aes-xts-plain64", "key_size": 512, "facts": {"cipher": "aes-xts-plain64"}},
]
_ALG_FIELDS = ("primitive", "classicalSecurityLevel", "nistQuantumSecurityLevel")


def test_run_cbom_describes_every_algorithm_and_links_keys_and_suites(api, world):
    import json as _json

    from test_cbom_posture import _store

    from backend.tests.support.cyclonedx_schema import json_errors, xml_errors

    engine, _ = world
    _src, run = _store(api, engine, N6_ASSETS)
    doc = _json.loads(api("GET", f"/1/cbom/sources/runs/{run['id']}/cbom").content)
    assert json_errors(doc) == []
    assert xml_errors(api("GET", f"/1/cbom/sources/runs/{run['id']}/cbom?format=xml").content) == []
    by_ref = {c["bom-ref"]: c for c in doc["components"]}
    deps = {d["ref"]: d["dependsOn"] for d in doc.get("dependencies") or []}
    algos = [c for c in doc["components"] if (c.get("cryptoProperties") or {}).get("assetType") == "algorithm"]
    named = {c["name"]: c["cryptoProperties"] for c in algos}
    # protocol -> its suites' algorithms (uses)
    proto = next(c for c in doc["components"] if (c.get("cryptoProperties") or {}).get("assetType") == "protocol")
    suites = {s["name"]: s for s in proto["cryptoProperties"]["protocolProperties"]["cipherSuites"]}
    ecdhe = [by_ref[r]["name"] for r in suites["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]["algorithms"]]
    assert ecdhe == ["ECDHE", "RSA", "AES-128-GCM", "SHA-256"]
    assert set(suites["TLS_AES_256_GCM_SHA384"]["algorithms"]) <= set(deps[proto["bom-ref"]])
    aes = named["AES-256-GCM"]
    assert aes["oid"] == "2.16.840.1.101.3.4.1.46"
    assert {k: aes["algorithmProperties"][k] for k in (*_ALG_FIELDS, "mode")} == {
        "primitive": "ae", "classicalSecurityLevel": 256, "nistQuantumSecurityLevel": 5, "mode": "gcm"}
    sha = named["SHA-256"]
    assert sha["oid"] == "2.16.840.1.101.3.4.2.1" and sha["algorithmProperties"]["nistQuantumSecurityLevel"] == 2
    # key -> algorithm (uses): the KMS key specs through algid
    keys = [c for c in doc["components"] if c["bom-ref"].startswith("zs-asset-")
            and (c.get("cryptoProperties") or {}).get("assetType") == "related-crypto-material"]
    assert len(keys) == 2
    for key in keys:
        ref = key["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]
        assert deps[key["bom-ref"]] == [ref]
    rsa = named["RSA-2048"]
    assert rsa["oid"] == "1.2.840.113549.1.1.1"
    assert rsa["algorithmProperties"]["classicalSecurityLevel"] == 112
    assert rsa["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    # storage and disk encryption: the resource (a data component, staging QA stg4 Q4-02) uses the cipher it states
    def used(name: str) -> dict:
        comp = next(c for c in doc["components"] if c["name"] == name)
        ref = next(p["value"] for p in comp["properties"] if p["name"] == "zs:algorithm_ref")
        assert comp["type"] == "data" and deps[comp["bom-ref"]] == [ref]
        return by_ref[ref]["cryptoProperties"]

    bucket = used("payments-ledger")["algorithmProperties"]
    assert (bucket["primitive"], bucket["classicalSecurityLevel"], bucket["nistQuantumSecurityLevel"]) == (
        "block-cipher", 256, 5)
    disk = used("data_crypt")["algorithmProperties"]
    assert (disk["primitive"], disk["mode"], disk["classicalSecurityLevel"]) == ("block-cipher", "other", 256)
    # every algorithm the document names carries a primitive other than "other" and a quantum level; a strength
    # wherever the name or the asset pins the size (a suite's ECDHE or RSA has no size of its own: none invented)
    unsized = {"ECDHE", "RSA"}
    for comp in algos:
        props = comp["cryptoProperties"]["algorithmProperties"]
        assert props.get("primitive") not in (None, "other", "unknown"), comp["name"]
        assert "nistQuantumSecurityLevel" in props, comp["name"]
        assert ("classicalSecurityLevel" in props) is (comp["name"] not in unsized), comp["name"]


# ------------------------------------------------------------------------------------------------ N14 D3 RBI basis
@pytest.mark.parametrize("entity,para", [("bank", "para 140"), ("nbfc", "para 118"), ("ucb", "para 25")])
def test_code_scan_pdf_cites_the_entity_rbi_direction_as_d14(entity: str, para: str) -> None:
    from reportlab.lib.styles import getSampleStyleSheet

    from backend.utilities.cbom_sources import regulated_entity as REG
    from backend.utilities.pdf import cbom_deliverable_text as authored
    from backend.utilities.pdf import rbi_compliance_pdf as R

    styles = getSampleStyleSheet()
    story: list = []
    compliance = {"rbi_free_ai_protection": {"pass": 3, "fail": 3, "not_bom_evidenceable": 2, "coverage": 0.5},
                  "disclaimer": "Advisory."}
    R._append_cbom_frameworks(story, compliance, REG.profile(entity), styles["Heading2"], styles["Normal"])
    text = " ".join(getattr(f, "text", "") for f in story)
    assert para in text, text
    assert authored.rbi_mapping_note(entity).split(" It is not")[0] in text
    assert "Cyber Security Framework, 2016" not in text


# ------------------------------------------------------------------------------------------------ review 6151264901 M1
# The weak-class probe list alone is not the server's accepted-suite list: these two endpoints (QA local3 run 1) were
# "not graded" on dev and became B 96 / C 80 with a false "no forward secrecy" cap although TLS 1.3 / X25519 was
# negotiated.
PROBE_ONLY_443 = {"service": "tls", "negotiated_version": "TLSv1.3", "negotiated_group": "X25519",
                  "versions": {"SSLv3": False, "TLSv1.0": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
                  "weak_ciphers_accepted": {"static_rsa": ["TLS_RSA_WITH_AES_128_GCM_SHA256"]}, "tls": True}
PROBE_ONLY_636 = {"service": "ldap", "ldap_tls_mode": "ldaps", "negotiated_version": "TLSv1.3",
                  "negotiated_group": "X25519", "tls": True,
                  "versions": {"SSLv3": False, "TLSv1.0": True, "TLSv1.1": True, "TLSv1.2": True, "TLSv1.3": True},
                  "weak_ciphers_accepted": {"obsolete": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
                                            "static_rsa": ["TLS_RSA_WITH_AES_128_GCM_SHA256"]}}


@pytest.mark.parametrize("facts", [PROBE_ONLY_443, PROBE_ONLY_636], ids=["10.232.0.101:443", "dc1.corp.test:636"])
def test_probe_only_endpoints_stay_not_graded(facts: dict) -> None:
    grade = NE.grade_tls(facts, DAY)
    assert grade.letter == "-" and grade.text == "not graded", grade
    assert grade.caps == ("not enough handshake data to grade",)
    assert not any("forward secrecy" in c for c in grade.caps)


def test_probe_only_anonymous_hit_is_f_with_its_reason() -> None:
    facts = {**PROBE_ONLY_443, "weak_ciphers_accepted": {"obsolete": ["TLS_ECDH_anon_WITH_AES_128_CBC_SHA"]}}
    grade = NE.grade_tls(facts, DAY)
    assert grade.letter == "F" and grade.score is None, grade
    assert "NULL, EXPORT or anonymous suite accepted" in grade.caps


def test_negotiated_tls13_or_ecdhe_group_is_forward_secrecy() -> None:
    facts = {**PROBE_ONLY_443, "negotiated_cipher": "TLS_RSA_WITH_AES_128_GCM_SHA256"}
    grade = NE.grade_tls(facts, DAY)
    assert not any("forward secrecy" in c for c in grade.caps), grade
    tls12 = {**facts, "negotiated_version": "TLSv1.2", "negotiated_group": "X25519"}
    assert not any("forward secrecy" in c for c in NE.grade_tls(tls12, DAY).caps)
    no_group = {**tls12, "negotiated_group": ""}
    assert "no forward secrecy (no ECDHE, DHE or TLS 1.3 suite accepted)" in NE.grade_tls(no_group, DAY).caps


# ------------------------------------------------------------------------------------------------ review 6151264901 m2
def test_cnsa_sources_are_the_2022_advisory_and_the_faq_dates_are_printed() -> None:
    from backend.utilities.pdf import cbom_deliverable_text as T

    rows = T.pqc_timeline_rows()
    pairs = next(r for r in rows if "prefer by / exclusively by" in r.milestone)
    assert pairs.source == "NSA CNSA 2.0 advisory (May 2025 re-issue of Sept 2022)"
    faq = next(r for r in rows if "1 Jan 2027" in r.milestone)
    assert faq.url.endswith("CSI_CNSA_2.0_FAQ_.PDF") and "FAQ" in faq.source
    for date in ("1 Jan 2027", "31 Dec 2030", "31 Dec 2031"):
        assert date in faq.milestone


# ------------------------------------------------------------------------------------------------ review 6151264901 m3
def test_cloud_root_ca_has_subject_and_issuer_in_the_run_cbom():
    from types import SimpleNamespace

    from backend.utilities.cbom_sources import inventory as INV

    facts = {"key_alg": "RSA_2048", "sig_alg": "SHA256WITHRSA", "status": "ACTIVE", "ca_type": "ROOT",
             "not_after": "2027-11-17T11:49:20Z", "not_before": "2026-11-17T10:49:20Z", "is_ca": True, "source": "aws"}
    row = SimpleNamespace(
        id=16, job_id=1, attempt=1, created_at=None, source_id=1, asset_type="cloud_ca", cdx_type="certificate",
        name="CN=ZeroShield-AWS-PCA-Test", algorithm="RSA", key_size=2048, protocol=None, target="aws:444455556666",
        location="arn:aws:acm-pca:ap-south-1:444455556666:certificate-authority/ca429b08", facts=facts,
        finding=None, finding_codes=[], impact="Info", quantum_vulnerable=True, collection=None)
    view = {"impact": "Info", "finding": None, "finding_codes": [], "as_of_run": None}
    comp = INV._component(row, "aws-pca-test", view=view)
    cert = comp["cryptoProperties"]["certificateProperties"]
    assert cert["subjectName"] == cert["issuerName"] == "CN=ZeroShield-AWS-PCA-Test"


# ------------------------------------------------------------------------------------------------ review 6151264901 m4
def test_a_certificate_is_deleted_only_when_every_sighting_says_so():
    from backend.utilities.cbom_sources import cert_estate as CE

    deleted = {"source": "aws", "ca_type": "ROOT", "status": "DELETED"}
    live = {"source": "aws", "ca_type": "ROOT", "status": "ACTIVE"}
    assert CE._lifecycle_of_all([deleted, deleted]) == "deleted"
    assert CE._lifecycle_of_all([deleted, live]) == ""
    assert CE._lifecycle_of_all([live, deleted]) == ""
    assert CE._lifecycle_of_all([deleted, {**deleted, "status": "REVOKED"}]) == "revoked"


def test_the_d8_note_names_the_dropped_ca_arn():
    import test_cbom_posture_qa2 as Q

    from backend.utilities.cbom_sources.cert_estate import unique_certificates
    from backend.utilities.pdf import cbom_cert_register_pdf as d8

    view = Q._with_estate()
    estate = unique_certificates(view)
    assert estate.provider_deleted == 1
    assert estate.provider_deleted_ids and estate.provider_deleted_ids[0].startswith("arn:aws:acm-pca:")
    assert estate.provider_deleted_ids[0] in d8._scope_note(estate, view)


# ------------------------------------------------------------------------------------------------ review 6151264901 n1
def test_two_key_tdea_is_80_bits_and_xts_parameter_set_matches_its_strength():
    from types import SimpleNamespace

    from backend.utilities.cbom_sources import inventory as INV
    from backend.utilities.cbom_sources.cdx_algorithm import describe

    assert describe("3DES", key_size=128)["classicalSecurityLevel"] == 80
    assert describe("3DES", key_size=192)["classicalSecurityLevel"] == 112
    row = SimpleNamespace(
        id=7, job_id=1, attempt=1, created_at=None, source_id=1, asset_type="disk_encryption", cdx_type="algorithm",
        name="data_crypt", algorithm="aes-xts-plain64", key_size=512, protocol=None, target="10.20.0.3",
        location="/dev/sdb1", facts={"cipher": "aes-xts-plain64"}, finding=None, finding_codes=[], impact="Info",
        quantum_vulnerable=False, collection=None)
    view = {"impact": "Info", "finding": None, "finding_codes": [], "as_of_run": None}
    # the volume is a data component (staging QA stg4 Q4-02) that uses the cipher's algorithm component
    parts = INV.CertificateParts()
    volume = INV._component(row, "linux", view=view, parts=parts)
    assert volume["type"] == "data"
    (cipher,) = parts.components()
    assert {"name": "zs:algorithm_ref", "value": cipher["bom-ref"]} in volume["properties"]
    algo = cipher["cryptoProperties"]["algorithmProperties"]
    assert algo["parameterSetIdentifier"] == "256" and algo["classicalSecurityLevel"] == 256

