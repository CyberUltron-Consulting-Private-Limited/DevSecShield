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
            and c["cryptoProperties"]["assetType"] == "related-crypto-material"]
    assert len(keys) == 2
    for key in keys:
        ref = key["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]
        assert deps[key["bom-ref"]] == [ref]
    rsa = named["RSA-2048"]
    assert rsa["oid"] == "1.2.840.113549.1.1.1"
    assert rsa["algorithmProperties"]["classicalSecurityLevel"] == 112
    assert rsa["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    # storage and disk encryption: the cipher they state
    bucket = named["payments-ledger"]["algorithmProperties"]
    assert (bucket["primitive"], bucket["classicalSecurityLevel"], bucket["nistQuantumSecurityLevel"]) == (
        "block-cipher", 256, 5)
    disk = named["data_crypt"]["algorithmProperties"]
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
