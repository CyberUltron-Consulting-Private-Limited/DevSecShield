"""CB-24 PR-1: crypto-agility fix class per finding code and per asset (pure; plan cb-24 §14 T1-T5, T7, T8, AG-7).

The class of every finding code comes from the reviewed table built into the knowledge base
(scripts/crypto_kb/sources/fix_class.json -> crypto_kb.json findings.<ns>.<CODE>.fix_class); context rules in
agility.py decide capability codes; the asset takes the hardest class of its codes.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.utilities.cbom_sources import agility as AG  # noqa: E402
from backend.utilities.cbom_sources import crypto_kb  # noqa: E402
from backend.utilities.cbom_sources.cbom_rows import page_row  # noqa: E402
from backend.utilities.cbom_sources.classify import classify  # noqa: E402

TABLE = ROOT / "scripts/crypto_kb/sources/fix_class.json"
NODE = {"lane": "node", "source_kind": "linux_servers", "provider": None, "operated_by": None, "application": None}


def _asset(asset_type, facts, ctx=NODE, algorithm=None, key_size=None, location=None):
    verdict = classify(asset_type, algorithm, key_size, None, facts, None)
    return verdict["finding_codes"], AG.evaluate("node", asset_type, verdict["finding_codes"], facts, ctx, location)


def _by_code(result):
    return {p["code"]: p for p in result["by_code"]}


# ------------------------------------------------------------------------------------------------ T8 table
def test_every_kb_code_has_a_fix_class_and_the_table_justifies_every_row():
    data = crypto_kb.load()
    table = json.loads(TABLE.read_text())
    for ns in ("node", "code"):
        codes = set(data["findings"][ns])
        assert codes and set(table[ns]) == codes, (ns, sorted(codes ^ set(table[ns])))
        for code, entry in data["findings"][ns].items():
            row = table[ns][code]
            assert entry["fix_class"] == {"class": row["class"], "capability": row["capability"], "basis": row["basis"]}
            assert row["class"] in AG.CLASSES, (ns, code)
            assert row["basis"].strip(), (ns, code)  # the justification column is never empty
            assert row["sources"] and all(s.strip() for s in row["sources"]), (ns, code)
            assert (ns, code) in AG.table()


def test_reviewed_counts_and_capability_codes_match_the_plan():
    table = json.loads(TABLE.read_text())
    count = {ns: {c: sum(1 for r in table[ns].values() if r["class"] == c) for c in AG.CLASSES} for ns in ("node", "code")}
    assert count["node"] == {"configurable": 130, "code-fixed": 0, "vendor-fixed": 9, "hardware-fixed": 1}  # +3 CT (#112), +2 KMS material (CB-33), +3 cert validity (CB-17), +3 legacy suites (CB-34), +6 Active Directory (FIX-B3, KERBEROS_ENCTYPES_DEFAULT from review 6028165471), +1 AD_FUNCTIONAL_LEVEL_PRE2008 (#493 review 6032906354 M1)
    # review B (PR #113): code WEAK_PROTOCOL / WEAK_CIPHER_SUITE -> code-fixed (CL-3 for config files),
    # KNOWN_TLS_VULNERABILITY -> configurable capability (CL-4 for Heartbleed)
    # +2 code-fixed: STATIC_SALT, WEAK_KDF_ITERATIONS (CB-27); +1: WEAK_RSA_EXPONENT (CB-28); +1: WEAK_KDF_COST (scrypt
    # cost, staging QA Q2-11)
    assert count["code"] == {"configurable": 16, "code-fixed": 21, "vendor-fixed": 0, "hardware-fixed": 0}
    caps = {(ns, c) for ns in table if ns in ("node", "code") for c, r in table[ns].items() if r["capability"]}
    assert caps == {("node", c) for c in ("IKE_NO_PQ", "NO_PQ_KEX", "NO_TLS12", "QUANTUM_VULNERABLE",
                                          "SSH_NO_PQ_KEX")} | {("code", "QUANTUM_VULNERABLE"),
                                                               ("code", "KNOWN_TLS_VULNERABILITY")}


def _build_kb_module():
    spec = importlib.util.spec_from_file_location("cb24_build_kb", ROOT / "scripts/crypto_kb/build_kb.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("damage, message", [
    (lambda t: t["node"].pop("PROTO_TLS10"), "no row for node:PROTO_TLS10"),
    (lambda t: t["code"].__setitem__("NOT_A_CODE", {"class": "configurable", "capability": False, "basis": "x",
                                                   "sources": ["x"]}), "which the KB does not have"),
    (lambda t: t["node"]["DSA"].__setitem__("class", "easy"), "is not one of"),
    (lambda t: t["node"]["DSA"].__setitem__("basis", " "), "needs a basis"),
    (lambda t: t["node"]["DSA"].__setitem__("sources", []), "needs a basis"),
])
def test_build_kb_refuses_a_table_with_a_missing_extra_or_unjustified_row(damage, message):
    mod = _build_kb_module()
    table = mod.load_fix_class()
    damage(table)
    findings = {ns: {c: {} for c in mod.load_fix_class()[ns]} for ns in ("node", "code")}
    with pytest.raises(SystemExit, match=message):
        mod.attach_fix_class(findings, table)


def test_agility_version_follows_the_module_and_the_table():
    v = AG.version()
    assert v.startswith("fx-1+") and len(v) == len("fx-1+") + 12 and v == AG.version()
    model = AG.model()
    assert [c["key"] for c in model["classes"]] == list(AG.VALUES)
    assert [c["rank"] for c in model["classes"][:4]] == [1, 2, 3, 4]
    assert {r["id"] for r in model["rules"]} == {"R-TABLE", "R-HW", "R-HW-UNREAD", "R-STACK", "R-TYPE", "R-VENDOR",
                                                 "R-INFERRED", "CL-1", "CL-2", "CL-3", "CL-4", "R-NO-ROW"}
    assert all(c["what"] and c["example"] for c in model["classes"])


# ------------------------------------------------------------------------------------------------ anchor cases
def test_t1_nginx_tls10_is_configurable_and_no_pq_kex_is_likely_vendor_fixed():
    codes, result = _asset("tls_endpoint", {"protocols": ["TLSv1", "TLSv1.2", "TLSv1.3"], "pq_group_supported": True})
    assert codes == ["PROTO_TLS10"]
    assert _by_code(result)["PROTO_TLS10"]["class"] == "configurable"
    assert _by_code(result)["PROTO_TLS10"]["rule"] == "R-TABLE"
    assert (result["fix_class"], result["confidence"]) == ("configurable", "observed")
    codes, result = _asset("tls_endpoint", {"protocols": ["TLSv1", "TLSv1.2", "TLSv1.3"], "pq_group_supported": False})
    per = _by_code(result)
    assert per["PROTO_TLS10"]["class"] == "configurable"
    assert (per["NO_PQ_KEX"]["class"], per["NO_PQ_KEX"]["rule"], per["NO_PQ_KEX"]["confidence"]) == \
        ("vendor-fixed", "R-INFERRED", "inferred")
    assert (result["fix_class"], result["confidence"]) == ("vendor-fixed", "inferred")
    assert AG.excluding_pq(result) == "configurable"


def test_t2_code_rsa1024_is_code_fixed_and_a_certificate_row_configurable():
    row = page_row({"asset_type": "algorithm", "finding_codes": ["WEAK_KEY_SIZE", "QUANTUM_VULNERABLE"],
                    "location": "src/Keys.java", "algorithm_type": "pke", "crypto_strength": "weak"})
    assert (row["fix_class"], row["fix_class_floor"], row["fix_class_confidence"]) == ("code-fixed", None, "observed")
    per = _by_code(AG.evaluate("code", "algorithm", ["WEAK_KEY_SIZE", "QUANTUM_VULNERABLE"], {}, AG.CODE_CONTEXT))
    assert per["QUANTUM_VULNERABLE"]["rule"] == "CL-1" and per["QUANTUM_VULNERABLE"]["class"] == "code-fixed"
    assert per["WEAK_KEY_SIZE"]["class"] == "code-fixed"
    cert = page_row({"asset_type": "certificate", "finding_codes": ["WEAK_CERTIFICATE_KEY"], "location": "certs/a.pem"})
    assert cert["fix_class"] == "configurable"
    # CL-1: a certificate row's post-quantum code needs the CA and peers: likely vendor-fixed
    cert_qv = page_row({"asset_type": "certificate", "finding_codes": ["QUANTUM_VULNERABLE"], "location": "c.pem"})
    assert (cert_qv["fix_class"], cert_qv["fix_class_confidence"]) == ("vendor-fixed", "inferred")
    clean = page_row({"asset_type": "algorithm", "finding_codes": [], "location": "x.py"})
    assert (clean["fix_class"], clean["fix_class_confidence"]) == ("none", None)


def test_cl2_library_codes_follow_the_artifact_kind_when_a_row_states_it():
    base = {"asset_type": "related-crypto-material", "finding_codes": ["EOL_CRYPTO_LIBRARY"], "location": "fw.bin!lib"}
    assert page_row(base)["fix_class"] == "code-fixed"  # table default: a bump in the team's own build
    assert page_row({**base, "artifact_kind": "firmware"})["fix_class"] == "hardware-fixed"
    assert page_row({**base, "artifact_kind": "binary"})["fix_class"] == "vendor-fixed"
    assert page_row({**base, "artifact_kind": "image"})["fix_class"] == "code-fixed"


def test_t3_schannel_tls10_is_configurable():
    codes, result = _asset("os_crypto_policy", {"schannel_protocols": {"TLS 1.0": {"server": {"enabled": True}}}})
    assert "PROTO_TLS10" in codes
    assert _by_code(result)["PROTO_TLS10"]["class"] == "configurable"
    assert result["fix_class"] == "configurable"


def test_t4_hsm_firmware_area_is_hardware_fixed_and_pkcs11_keys_follow_the_token():
    assert AG.evidence_area_fields("hsm_firmware", {"model": "Thales Luna 7", "firmware": "7.8.4"}) == \
        {"fix_class": "hardware-fixed", "not_assessed": False}
    assert AG.evidence_area_fields("hsm_firmware", {}) == {"fix_class": None, "not_assessed": True}
    assert AG.evidence_area_fields("key_ceremonies", {"ceremony": "yes"}) == {"fix_class": None, "not_assessed": False}
    key = {"store": "pkcs11", "key_class": "private", "key_type": "RSA", "key_size": 2048}
    hw = AG.evaluate("node", "managed_key", ["QUANTUM_VULNERABLE"], {**key, "token_class": "hardware"},
                     {**NODE, "source_kind": "key_manager"})
    assert (hw["fix_class"], _by_code(hw)["QUANTUM_VULNERABLE"]["rule"]) == ("hardware-fixed", "R-HW")
    unread = AG.evaluate("node", "managed_key", ["QUANTUM_VULNERABLE"], key, {**NODE, "source_kind": "key_manager"})
    assert (unread["fix_class"], unread["floor"], _by_code(unread)["QUANTUM_VULNERABLE"]["rule"]) == \
        ("unknown", "vendor-fixed", "R-HW-UNREAD")  # either token type resolves to at least vendor-fixed
    soft = AG.evaluate("node", "managed_key", ["QUANTUM_VULNERABLE"], {**key, "token_class": "software"},
                       {**NODE, "source_kind": "key_manager"})
    assert (soft["fix_class"], soft["confidence"], _by_code(soft)["QUANTUM_VULNERABLE"]["rule"]) == \
        ("vendor-fixed", "observed", "R-TYPE")


def test_t5_vendors_and_vendor_operated_sources_are_vendor_fixed():
    assert AG.evidence_vendor_fields() == {"fix_class": "vendor-fixed", "not_assessed": False}
    assert AG.evidence_area_fields("third_party_vendors", {"tls": "TLS 1.2 only"})["fix_class"] == "vendor-fixed"
    facts = {"protocols": ["TLSv1", "TLSv1.2", "TLSv1.3"], "pq_group_supported": True}
    _codes, ours = _asset("tls_endpoint", facts)
    assert ours["fix_class"] == "configurable"
    _codes, saas = _asset("tls_endpoint", facts, {**NODE, "operated_by": "vendor"})
    assert (saas["fix_class"], saas["confidence"], _by_code(saas)["PROTO_TLS10"]["rule"]) == \
        ("vendor-fixed", "observed", "R-VENDOR")
    okta = {**NODE, "source_kind": "idp", "provider": "okta"}
    signing = AG.evaluate("node", "signing_key", ["QUANTUM_VULNERABLE"], {"kty": "RSA"}, okta)
    assert signing["fix_class"] == "vendor-fixed" and signing["confidence"] == "observed"
    # vendor-operated never lowers a harder class: an appliance's capability code stays hardware-fixed
    appliance = AG.evaluate("node", "appliance_config", ["NO_PQ_KEX"], {},
                            {**NODE, "source_kind": "appliance", "operated_by": "vendor"})
    assert appliance["fix_class"] == "hardware-fixed"


def test_ag7_ssh_banner_decides_the_post_quantum_kex_class():
    def ssh(banner):
        return AG.evaluate("node", "ssh_endpoint", ["SSH_NO_PQ_KEX"], {"banner": banner} if banner else {}, NODE)
    new = ssh("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
    assert (new["fix_class"], new["confidence"], _by_code(new)["SSH_NO_PQ_KEX"]["rule"]) == \
        ("configurable", "observed", "R-STACK")
    old = ssh("SSH-2.0-OpenSSH_8.7")
    assert (old["fix_class"], old["confidence"]) == ("vendor-fixed", "observed")
    assert "OpenSSH 8.7" in _by_code(old)["SSH_NO_PQ_KEX"]["fact"]
    none = ssh(None)
    assert (none["fix_class"], none["confidence"]) == ("vendor-fixed", "inferred")


def test_r_hw_and_r_type_cover_ot_aws_kms_acm_and_windows_keys():
    modbus = AG.evaluate("node", "ot_endpoint", ["MODBUS_PLAINTEXT"], {}, {**NODE, "source_kind": "network_range"})
    assert (modbus["fix_class"], modbus["confidence"]) == ("hardware-fixed", "observed")  # always the device
    aws = {**NODE, "source_kind": "aws_account"}
    kms = AG.evaluate("node", "kms_key", ["QUANTUM_VULNERABLE"], {"key_spec": "RSA_2048"}, aws,
                      "arn:aws:kms:eu-west-1:111122223333:key/abc")
    assert (kms["fix_class"], kms["confidence"]) == ("code-fixed", "observed")
    azure = AG.evaluate("node", "kms_key", ["QUANTUM_VULNERABLE"], {}, {**NODE, "source_kind": "azure_subscription"},
                        "https://v.vault.azure.net/keys/k")
    assert (azure["fix_class"], azure["confidence"]) == ("vendor-fixed", "inferred")  # no AWS fact: never easier
    acm = AG.evaluate("node", "certificate", ["QUANTUM_VULNERABLE"], {}, aws,
                      "arn:aws:acm:eu-west-1:111122223333:certificate/x")
    assert (acm["fix_class"], acm["confidence"]) == ("vendor-fixed", "observed")
    win = {"source": "windows-store", "has_private_key": True}
    unread = AG.evaluate("node", "certificate", ["QUANTUM_VULNERABLE"], win, {**NODE, "source_kind": "windows_servers"})
    assert unread["fix_class"] == "unknown"
    tpm = AG.evaluate("node", "certificate", ["QUANTUM_VULNERABLE"], {**win, "key_provider_class": "tpm"}, NODE)
    assert tpm["fix_class"] == "hardware-fixed"
    no_key = AG.evaluate("node", "certificate", ["QUANTUM_VULNERABLE"], {"source": "windows-store"}, NODE)
    assert (no_key["fix_class"], no_key["confidence"]) == ("vendor-fixed", "inferred")


# ------------------------------------------------------------------------------------------------ T7 asset rule
def _p(cls, floor=None, confidence="observed"):
    return {"code": "X", "class": cls, "floor": floor, "confidence": None if cls == "unknown" else confidence}


def test_t7_asset_rule_hardest_unknown_with_floor_and_none():
    assert AG.asset_class([_p("configurable"), _p("unknown")]) == \
        {"fix_class": "unknown", "floor": "configurable", "confidence": None}
    assert AG.asset_class([_p("unknown"), _p("hardware-fixed")])["fix_class"] == "hardware-fixed"
    assert AG.asset_class([]) == {"fix_class": "none", "floor": None, "confidence": None}
    assert AG.asset_class([_p("configurable"), _p("vendor-fixed", confidence="inferred"), _p("code-fixed")]) == \
        {"fix_class": "vendor-fixed", "floor": None, "confidence": "inferred"}
    coverage = AG.evaluate("node", "tls_endpoint", ["COVERAGE_DENIED"], {}, NODE)
    assert coverage["fix_class"] == "none" and coverage["by_code"] == []
    legacy = AG.evaluate("code", "algorithm", ["FINDING"], {}, AG.CODE_CONTEXT)
    assert (legacy["fix_class"], _by_code(legacy)["FINDING"]["rule"]) == ("unknown", "R-NO-ROW")
    assert _by_code(legacy)["FINDING"]["unknown_reason"] == "no_fix_class"


def test_a_kb_without_fix_classes_makes_every_code_unknown_never_configurable(monkeypatch):
    data = json.loads(json.dumps(crypto_kb.load()))
    for ns in ("node", "code"):
        for entry in data["findings"][ns].values():
            entry.pop("fix_class", None)
    data["kb_version"] = "2099.01.01.1"
    monkeypatch.setattr(crypto_kb, "load", lambda: data)
    result = AG.evaluate("node", "tls_endpoint", ["PROTO_TLS10"], {}, NODE)
    assert result["fix_class"] == "unknown" and result["by_code"][0]["rule"] == "R-NO-ROW"
    assert AG.version().startswith("fx-1+")


def test_self_fixable_share():
    assert AG.self_fixable_pct({"configurable": 3, "code-fixed": 1, "vendor-fixed": 4, "unknown": 9, "none": 5}) == 50.0
    assert AG.self_fixable_pct({"unknown": 2, "none": 1}) is None


# ------------------------------------------------------------------------------------------- review A (PR #113)
def test_hw_unread_floor_is_vendor_fixed_and_reasons_count_assets():
    key = {"store": "pkcs11", "key_class": "private"}
    unread = AG.evaluate("node", "managed_key", ["QUANTUM_VULNERABLE"], key, NODE)
    assert (unread["fix_class"], unread["floor"]) == ("unknown", "vendor-fixed")
    win = AG.evaluate("node", "certificate", ["QUANTUM_VULNERABLE", "CERT_EXPIRED"],
                      {"source": "windows-store", "has_private_key": True}, NODE)
    assert (win["fix_class"], win["floor"]) == ("unknown", "vendor-fixed")  # not "at least configurable"


@pytest.mark.parametrize("bad", [["pkcs11"], {"a": 1}, {1, 2}, ("x",)])
def test_non_scalar_deciding_facts_are_read_as_unreadable_never_raise(bad):
    for fact in ("store", "token_class", "source", "key_provider_class", "banner", "artifact_kind", "arn"):
        result = AG.evaluate("node", "managed_key", ["QUANTUM_VULNERABLE", "DSA"], {fact: bad}, NODE)
        assert result["fix_class"] == "unknown" and result["floor"] == "vendor-fixed", fact
        assert {p["unknown_reason"] for p in result["by_code"]} == {"fact_unreadable", None}, fact
    ctx = {**NODE, "provider": ["okta"], "operated_by": {"v": 1}, "source_kind": ["appliance"]}
    assert AG.evaluate("node", "tls_endpoint", ["PROTO_TLS10"], {}, ctx)["fix_class"] == "configurable"
    assert AG.code_row_fields({"asset_type": ["algorithm"], "finding_codes": ["WEAK_RNG", ["X"]],
                               "artifact_kind": ["firmware"]})["fix_class"] == "code-fixed"


@pytest.mark.parametrize("partition", ["aws", "aws-us-gov", "aws-cn"])
def test_arn_partitions_are_recognised(partition):
    acm = AG.evaluate("node", "certificate", ["QUANTUM_VULNERABLE"], {}, NODE,
                      f"arn:{partition}:acm:us-gov-west-1:111122223333:certificate/x")
    assert (acm["fix_class"], acm["confidence"]) == ("vendor-fixed", "observed"), partition
    kms = AG.evaluate("node", "kms_key", ["QUANTUM_VULNERABLE"], {}, NODE, f"arn:{partition}:kms:r:1:key/k")
    assert (kms["fix_class"], kms["confidence"]) == ("code-fixed", "observed"), partition


def test_unknown_reasons_count_each_asset_once():
    class Row:
        job_id, source_id, asset_type, location, facts = None, None, "algorithm", "x", {}

    acc = AG.RunAgility.__new__(AG.RunAgility)
    acc._jobs, acc._sources, acc._ctx, acc._kb = {}, {}, {}, crypto_kb.version()
    from collections import Counter
    acc.all, acc.excl_pq, acc.reasons, acc.systems = Counter(), Counter(), Counter(), {}
    acc.add(Row(), ["FINDING", "WEAK_OR_QUANTUM_VULNERABLE"])
    assert acc.result()["unknown_reasons"] == {"no_fix_class": 1}
    assert acc.result()["fix_classes"]["unknown"] == 1


# ------------------------------------------------------------------------------------------- review B (PR #113)
@pytest.mark.parametrize("location, expected", [
    ("src/client.py:14", "code-fixed"), ("cmd/main.go", "code-fixed"), ("nginx/conf.d/site.conf:3", "configurable"),
    ("deploy/values.yaml", "configurable"), ("infra/main.tf", "configurable"), ("README", "code-fixed"),
])
def test_cl3_file_kind_decides_protocol_suite_and_verification_rows(location, expected):
    for code in ("WEAK_PROTOCOL", "WEAK_CIPHER_SUITE", "TLS_VERIFICATION_DISABLED"):
        row = page_row({"asset_type": "protocol", "finding_codes": [code], "location": location})
        assert row["fix_class"] == expected, (code, location)
        assert row["fix_class_confidence"] == "observed"


def test_cl4_heartbleed_is_vendor_fixed_poodle_robot_configurable_unread_unknown():
    base = {"asset_type": "protocol", "finding_codes": ["KNOWN_TLS_VULNERABILITY"], "location": "testssl/r.json"}
    heart = page_row({**base, "vulnerabilities": [{"item": "HEARTBLEED", "status": "scored"},
                                                  {"item": "POODLE", "status": "scored"}]})
    assert (heart["fix_class"], heart["fix_class_confidence"]) == ("vendor-fixed", "observed")
    poodle = page_row({**base, "description": "tls_endpoint example.com:443: POODLE, ROBOT"})
    assert (poodle["fix_class"], poodle["fix_class_confidence"]) == ("configurable", "observed")
    unread = page_row({**base, "description": "tls_endpoint example.com:443: KNOWN_TLS_VULNERABILITY."})
    assert (unread["fix_class"], unread["fix_class_floor"]) == ("unknown", "configurable")


def test_r_type_aws_services_where_the_customer_can_opt_in():
    aws = {**NODE, "source_kind": "aws_account"}
    alb = AG.evaluate("node", "load_balancer_tls", ["QUANTUM_VULNERABLE"], {"ssl_policy": "ELBSecurityPolicy-2016-08"},
                      aws, "arn:aws:elasticloadbalancing:eu-west-1:1:listener/app/a/b/c")
    assert (alb["fix_class"], alb["confidence"]) == ("configurable", "observed")
    classic = AG.evaluate("node", "load_balancer_tls", ["QUANTUM_VULNERABLE"], {"classic": True}, aws,
                          "arn:aws:elasticloadbalancing:eu-west-1:1:loadbalancer/x#listener/443")
    assert (classic["fix_class"], classic["confidence"]) == ("vendor-fixed", "inferred")
    pca = AG.evaluate("node", "cloud_ca", ["QUANTUM_VULNERABLE"], {}, aws,
                      "arn:aws:acm-pca:eu-west-1:1:certificate-authority/x")
    assert (pca["fix_class"], pca["confidence"]) == ("configurable", "observed")
    rds = AG.evaluate("node", "cloud_ca", ["QUANTUM_VULNERABLE"], {}, aws, "arn:aws:rds:eu-west-1:1:db:x#ca")
    assert (rds["fix_class"], rds["confidence"]) == ("vendor-fixed", "observed")
    lam = AG.evaluate("node", "cloud_secret", ["SECRET_IN_CONFIG"], {"service": "lambda"}, aws,
                      "arn:aws:lambda:eu-west-1:1:function:f#environment/KEY")
    assert (lam["fix_class"], _by_code(lam)["SECRET_IN_CONFIG"]["rule"]) == ("code-fixed", "R-TYPE")
    unit = AG.evaluate("node", "host_secret", ["SECRET_IN_CONFIG"], {"service": "systemd"}, NODE)
    assert unit["fix_class"] == "configurable"


def test_r_hw_on_an_appliance_is_inferred_until_the_firmware_is_read():
    gw = AG.evaluate("node", "ike_endpoint", ["IKE_NO_PQ"], {}, {**NODE, "source_kind": "appliance"})
    assert (gw["fix_class"], gw["confidence"], _by_code(gw)["IKE_NO_PQ"]["rule"]) == \
        ("hardware-fixed", "inferred", "R-HW")


def test_q4_09_private_ca_leaf_is_configurable_and_aws_sso_saml_rows_agree():
    """Staging QA stg3 Q4-09: a leaf certificate issued by the team's own private CA (no public trust path and no AIA
    issuer, or an ACM certificate issued by the team's AWS Private CA) fell to vendor-fixed (inferred); the AWS SSO
    SAML provider's certificate read configurable (self-signed) while its signing-key row read vendor-fixed.  The
    deciding facts are in the memo key (#528): two certificates that differ only in them never share a class."""
    ctx = AG.node_context()
    codes = ["QUANTUM_VULNERABLE"]
    lab = {"subject": "CN=shop.lab", "issuer": "O=ZeroShield Lab,CN=ZS CBOM Lab Root CA", "self_signed": False,
           "chain_issuer": "missing", "aia_ca_issuers": False}
    assert AG.evaluate("node", "certificate", codes, lab, ctx, "10.232.0.45:443#chain[0]")["fix_class"] == "configurable"
    # the same leaf with an AIA issuer (a public CA's leaf whose intermediate the server did not send) stays the CA's
    public = {**lab, "issuer": "CN=R11,O=Let's Encrypt,C=US", "aia_ca_issuers": True}
    assert AG.evaluate("node", "certificate", codes, public, ctx, "10.232.0.46:443#chain[0]")["fix_class"] == \
        "vendor-fixed"
    pca = {"subject": "CN=api.internal", "issuer": "CN=Corp Issuing CA", "aws_type": "PRIVATE"}
    acm_arn = "arn:aws:acm:ap-south-1:111122223333:certificate/abc"
    assert AG.evaluate("node", "certificate", codes, pca, ctx, acm_arn)["fix_class"] == "configurable"
    amazon = {**pca, "aws_type": "AMAZON_ISSUED", "issuer": "Amazon"}
    assert AG.evaluate("node", "certificate", codes, amazon, ctx, acm_arn)["fix_class"] == "vendor-fixed"
    saml = "arn:aws:iam::935951870001:saml-provider/AWSSSO_6afdf9f36ce84_DO_NOT_DELETE"
    cert = {"subject": "C=US,O=Amazon,OU=IDAS,CN=amazonaws.com", "issuer": "C=US,O=Amazon,OU=IDAS,CN=amazonaws.com",
            "self_signed": True}
    cert_class = AG.evaluate("node", "certificate", codes, cert, ctx, saml)["fix_class"]
    key_class = AG.evaluate("node", "signing_key", codes, {}, ctx, saml)["fix_class"]
    assert cert_class == key_class == "vendor-fixed"
    assert AG._deciding("certificate", lab, "x#chain[0]") != AG._deciding("certificate", public, "x#chain[0]")
