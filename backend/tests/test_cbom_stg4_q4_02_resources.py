"""Staging QA round 4, lane q4, Q4-02 remainder: run CBOMs 54 / 57 still listed S3 buckets (storage_encryption), a SQL
Server TDE database (db_encryption), Vault PKI roles / EJBCA profiles (ca_template) and CA issuers (ca_authority) as
CycloneDX ``algorithm`` components named after the resource ("ai-mesh-tfstate-935951870001", "labdb", "EJBCA ROOTCA").

Now the resource is the component it is (``data`` / ``platform``, with ``zs:component_role``) and ``dependsOn`` one
algorithm component named for the algorithm (AES-256, RSA-2048, Falcon-512), shared by every resource with it. The
document still validates against the CycloneDX 1.6 JSON schema and XSD, and ``zs:asset_count`` is unchanged (Rule P).
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_cbom_posture import _store  # noqa: E402
import test_cbom_sources_api as SOURCES_API  # noqa: E402

from backend.tests.support.cyclonedx_schema import json_errors, xml_errors  # noqa: E402

globals().update(api=SOURCES_API.api, world=SOURCES_API.world)

RESOURCES = [
    {"type": "storage_encryption", "target": "aws:935951870001", "location": "arn:aws:s3:::ai-mesh-tfstate-935951870001",
     "name": "ai-mesh-tfstate-935951870001", "facts": {"sse_algorithm": "AES256", "bucket_key_enabled": False}},
    {"type": "storage_encryption", "target": "aws:935951870001", "location": "arn:aws:s3:::devsecshield-storage",
     "name": "devsecshield-storage", "facts": {"sse_algorithm": "aws:kms"}},
    {"type": "db_encryption", "target": "10.232.0.22", "location": "10.232.0.22:1433/labdb#tde", "name": "labdb",
     "algorithm": "AES", "key_size": 256, "facts": {"engine": "mssql", "encrypted": True}},
    {"type": "db_encryption", "target": "10.232.0.23", "location": "10.232.0.23:1521/USERS#tde", "name": "USERS",
     "facts": {"engine": "oracle", "tablespace": "USERS", "encrypted": False}},
    {"type": "ca_template", "target": "10.232.0.32", "location": "https://10.232.0.32:8200/pki/roles/legacy",
     "name": "pki/legacy", "algorithm": "RSA", "key_size": 2048, "facts": {"allow_any_name": True}},
    {"type": "ca_template", "target": "ejbca.lab", "location": "https://ejbca.lab:8443/ejbca/ejbca-rest-api/profile/ROOTCA",
     "name": "EJBCA ROOTCA", "algorithm": "Falcon-512", "facts": {}},
    {"type": "ca_template", "target": "ejbca.lab", "location": "https://ejbca.lab:8443/ejbca/ejbca-rest-api/profile/SUBCA",
     "name": "EJBCA SUBCA", "algorithm": "Falcon-512", "facts": {}},
    {"type": "ca_authority", "target": "10.232.0.32",
     "location": "https://10.232.0.32:8200/pki/issuer/c466f963-5f41-d3aa-1d20-f4b011293451#config",
     "name": "pki: c466f963-5f41-d3aa-1d20-f4b011293451", "algorithm": "RSA", "key_size": 2048,
     "facts": {"sig_alg": "sha256WithRSAEncryption"}},
]
RESOURCE_NAMES = {r["name"] for r in RESOURCES}


def _doc(api, world):
    engine, _ = world
    _src, run = _store(api, engine, RESOURCES)
    r = api("GET", f"/1/cbom/sources/runs/{run['id']}/cbom")
    assert r.status_code == 200, r.text
    return run, r.json()


def _props(comp):
    return {p["name"]: p["value"] for p in comp.get("properties") or []}


def test_resources_are_not_algorithm_components(api, world):
    _run, doc = _doc(api, world)
    by_name = {c["name"]: c for c in doc["components"]}
    algorithms = [c for c in doc["components"] if c.get("type") == "cryptographic-asset"
                  and c["cryptoProperties"]["assetType"] == "algorithm"]
    assert not RESOURCE_NAMES & {c["name"] for c in algorithms}
    expected = {"ai-mesh-tfstate-935951870001": ("data", "encrypted_resource", "AES-256"),
                "devsecshield-storage": ("data", "encrypted_resource", "AES-256"),
                "labdb": ("data", "encrypted_resource", "AES-256"),
                "pki/legacy": ("data", "certificate_profile", "RSA-2048"),
                "EJBCA ROOTCA": ("data", "certificate_profile", "Falcon-512"),
                "EJBCA SUBCA": ("data", "certificate_profile", "Falcon-512"),
                "pki: c466f963-5f41-d3aa-1d20-f4b011293451": ("platform", "certificate_authority", "RSA-2048")}
    by_ref = {c["bom-ref"]: c for c in doc["components"]}
    deps = {d["ref"]: d for d in doc["dependencies"]}
    for name, (kind, role, algorithm) in expected.items():
        comp = by_name[name]
        props = _props(comp)
        assert comp["type"] == kind and "cryptoProperties" not in comp, name
        assert props["zs:component_role"] == role and comp["bom-ref"].startswith("zs-asset-"), name
        target = by_ref[props["zs:algorithm_ref"]]
        assert target["name"] == algorithm and target["cryptoProperties"]["assetType"] == "algorithm", name
        assert deps[comp["bom-ref"]]["dependsOn"] == [target["bom-ref"]], name
        # the grade, findings and fix class stay on the resource (still an asset of the run)
        assert props["zs:asset_type"] and "zs:pqc_class" in props, name
    # one algorithm component per algorithm, shared by the resources that use it
    assert _props(by_name["EJBCA ROOTCA"])["zs:algorithm_ref"] == _props(by_name["EJBCA SUBCA"])["zs:algorithm_ref"]
    assert _props(by_name["labdb"])["zs:algorithm_ref"] == \
        _props(by_name["ai-mesh-tfstate-935951870001"])["zs:algorithm_ref"]
    aes = by_ref[_props(by_name["labdb"])["zs:algorithm_ref"]]["cryptoProperties"]["algorithmProperties"]
    assert aes["primitive"] == "block-cipher" and aes["nistQuantumSecurityLevel"] == 5
    falcon = by_ref[_props(by_name["EJBCA ROOTCA"])["zs:algorithm_ref"]]["cryptoProperties"]["algorithmProperties"]
    assert falcon["primitive"] == "signature"
    rsa = by_ref[_props(by_name["pki/legacy"])["zs:algorithm_ref"]]["cryptoProperties"]
    assert rsa["algorithmProperties"]["nistQuantumSecurityLevel"] == 0 and rsa["oid"] == "1.2.840.113549.1.1.1"
    # a resource that states no algorithm stays a posture fact
    assert by_name["USERS"]["type"] == "data" and _props(by_name["USERS"])["zs:component_role"] == "posture_fact"


def test_asset_count_is_unchanged_and_the_document_validates(api, world):
    run, doc = _doc(api, world)
    meta = _props(doc["metadata"])
    assets = [c for c in doc["components"] if c["bom-ref"].startswith("zs-asset-")]
    assert meta["zs:asset_count"] == str(len(assets)) == str(len(RESOURCES))
    assert json_errors(doc) == []
    x = api("GET", f"/1/cbom/sources/runs/{run['id']}/cbom?format=xml").content
    assert xml_errors(x) == []
    assert b"zs:algorithm_ref" in x
