"""Staging QA round 3, lane q4, Q4-02: the run CBOM of a run shaped like staging run #8.

Failing first on dev 69e246e25:
* posture facts (an OS crypto policy "Ubuntu 24.04.5 LTS", an Oracle tablespace "USERS" without encryption, a Vault
  transit mount, a Kubernetes cluster) were ``cryptographic-asset`` components of assetType ``algorithm`` with
  primitive ``other``;
* the Windows signature name sha256RSA and an ECDSA P-256 key carried no ``oid`` (AES and 3DES without a mode keep
  none, as in the code lane, and now say why: ``zs:oid_basis``);
* no dependency used CycloneDX 1.6 ``provides`` (a TLS endpoint implements the algorithms of the suites it offers).

Oracles: the published CycloneDX 1.6 JSON schema and XSD (``support/cyclonedx_schema``).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_cbom_posture import _store  # noqa: E402
import test_cbom_sources_api as SOURCES_API  # noqa: E402

from backend.tests.support.cyclonedx_schema import json_errors, xml_errors  # noqa: E402

globals().update(api=SOURCES_API.api, world=SOURCES_API.world)

RUN8_SHAPED = [
    {"type": "os_crypto_policy", "target": "10.232.0.10", "location": "os", "name": "Ubuntu 24.04.5 LTS",
     "facts": {"os": {"PRETTY_NAME": "Ubuntu 24.04.5 LTS"}}},
    {"type": "db_encryption", "target": "10.232.0.23", "location": "10.232.0.23:1521/USERS#tde", "name": "USERS",
     "facts": {"engine": "oracle", "tablespace": "USERS", "encrypted": False}},
    {"type": "db_encryption", "target": "10.232.0.22", "location": "10.232.0.22:1433/labdb#tde", "name": "labdb",
     "algorithm": "AES", "key_size": 256, "facts": {"engine": "mssql", "encrypted": True}},
    {"type": "key_store", "target": "10.232.0.32", "location": "https://10.232.0.32:8200/transit",
     "name": "Vault transit transit", "facts": {"kind": "vault_transit"}},
    {"type": "k8s_cluster", "target": "https://172.24.0.2:6443", "location": "https://172.24.0.2:6443",
     "name": "v1.33.1", "facts": {"version": "v1.33.1"}},
    {"type": "kms_key", "target": "vault", "location": "https://10.232.0.32:8200/transit/keys/legacy",
     "name": "legacy", "algorithm": "3DES", "key_size": 168, "facts": {"key_state": "Enabled"}},
    {"type": "kms_key", "target": "vault", "location": "https://10.232.0.32:8200/transit/keys/sign",
     "name": "sign", "algorithm": "ECDSA", "facts": {"curve": "P-256", "key_state": "Enabled"}},
    {"type": "certificate", "target": "10.232.0.40", "location": "cert:LocalMachine/My/ab12", "name": "win-web",
     "algorithm": "RSA", "key_size": 2048,
     "facts": {"subject": "CN=win-web", "issuer": "CN=ZS Lab Enterprise CA", "sig_alg": "sha256RSA",
               "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"}},
    {"type": "tls_endpoint", "target": "10.232.0.45", "location": "10.232.0.45:443",
     "facts": {"protocols": ["TLSv1.2", "TLSv1.3"],
               "ciphers": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"]}},
]


def _doc(api, world):
    engine, _ = world
    _src, run = _store(api, engine, RUN8_SHAPED)
    r = api("GET", f"/1/cbom/sources/runs/{run['id']}/cbom")
    assert r.status_code == 200, r.text
    return run, r.json()


def test_posture_facts_are_not_algorithms(api, world):
    _run, doc = _doc(api, world)
    by_name = {c["name"]: c for c in doc["components"]}
    assert by_name["Ubuntu 24.04.5 LTS"]["type"] == "operating-system"
    assert by_name["USERS"]["type"] == "data"
    assert by_name["Vault transit transit"]["type"] == "platform"
    assert by_name["v1.33.1"]["type"] == "platform"
    for name in ("Ubuntu 24.04.5 LTS", "USERS", "Vault transit transit", "v1.33.1"):
        comp = by_name[name]
        assert "cryptoProperties" not in comp
        props = {p["name"]: p["value"] for p in comp["properties"]}
        assert props["zs:component_role"] == "posture_fact" and props["zs:asset_type"]
    # a storage setting that states its cipher is the encrypted resource, which uses an algorithm component named for
    # the cipher, with its quantum level (staging QA stg4 Q4-02)
    labdb_props = {p["name"]: p["value"] for p in by_name["labdb"]["properties"]}
    assert by_name["labdb"]["type"] == "data" and labdb_props["zs:component_role"] == "encrypted_resource"
    aes = next(c for c in doc["components"] if c["bom-ref"] == labdb_props["zs:algorithm_ref"])
    labdb = aes["cryptoProperties"]
    assert aes["name"] == "AES-256" and labdb["algorithmProperties"]["nistQuantumSecurityLevel"] == 5
    # no algorithm component is a bare "other" any more
    other = [c["name"] for c in doc["components"] if c.get("type") == "cryptographic-asset"
             and c["cryptoProperties"]["assetType"] == "algorithm"
             and c["cryptoProperties"]["algorithmProperties"].get("primitive") == "other"]
    assert other == []
    # the posture facts are still assets of the run (counted, kept for VEX affects)
    meta = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert meta["zs:asset_count"] == str(sum(1 for c in doc["components"] if c["bom-ref"].startswith("zs-asset-")))


def test_real_algorithms_carry_oids_from_algid(api, world):
    _run, doc = _doc(api, world)
    algs = {c["name"]: c["cryptoProperties"] for c in doc["components"]
            if c.get("type") == "cryptographic-asset" and c["cryptoProperties"]["assetType"] == "algorithm"}
    assert algs["sha256RSA"]["oid"] == "1.2.840.113549.1.1.11"
    assert algs["sha256RSA"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    # an ECDSA key on P-256 is an id-ecPublicKey key (RFC 5480), its quantum level 0
    assert algs["ECDSA"]["oid"] == "1.2.840.10045.2.1"
    assert algs["ECDSA"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    # 3DES and AES without a mode keep no OID (the code lane's rule: none is invented) and say why; quantum level kept
    assert algs["3DES"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    comps = {c["name"]: c for c in doc["components"]}
    missing = sorted(name for name, cp in algs.items() if "oid" not in cp)
    assert missing and all(name.startswith(("AES", "3DES")) for name in missing), missing
    for name in missing:
        assert any(p["name"] == "zs:oid_basis" for p in comps[name]["properties"]), name


def test_tls_endpoint_provides_its_suite_algorithms_and_validates(api, world):
    run, doc = _doc(api, world)
    by_ref = {c["bom-ref"]: c for c in doc["components"]}
    proto = next(c for c in doc["components"] if c.get("type") == "cryptographic-asset"
                 and c["cryptoProperties"].get("assetType") == "protocol")
    suite_algs = {a for s in proto["cryptoProperties"]["protocolProperties"]["cipherSuites"]
                  for a in s.get("algorithms") or []}
    assert suite_algs
    dep = next(d for d in doc["dependencies"] if d["ref"] == proto["bom-ref"])
    assert set(dep["provides"]) == suite_algs and set(dep["provides"]) <= set(by_ref)
    assert json_errors(doc) == []
    x = api("GET", f"/1/cbom/sources/runs/{run['id']}/cbom?format=xml").content
    assert xml_errors(x) == [] and b"<provides" in x
