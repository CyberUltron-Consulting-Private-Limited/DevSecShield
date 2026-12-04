"""Staging QA round 3, lane q2 (D3 / D4 / D11): the engine-side fixes.

* N-Q2-1: a post-quantum name resolves through algid before any curve; hybrids are
  their registered named groups (no single-primitive OID, the KEM's category); Go's
  ``mlkem.*768`` identifiers carry the set; the CERT-In OID check never counts a
  classical OID on a post-quantum asset.
* N-Q2-2: X448 needs a call / API context; fiat-crypto's ``x448`` temporaries are no
  use; the package that implements X448 is reported at its ``ScalarMult``.
* N-Q2-3: SSH suite rules skip PEM labels and key-format tables; a PyJWT header peek
  is no JWT-none; a real unverified decode stays one.
* N-Q2-6: NTIA / CERT-In SBOM verdicts agree with the SBOM's own fields.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aibom.cbom.detect import detect_crypto
from aibom.compliance.base import Requirement
from aibom.emit.crypto_oid import algorithm_oid
from aibom.integrations.cbom_devsecshield import scan_crypto_to_devsecshield
from aibom.sbom.compliance import run_sbom_compliance

_X25519_OID = "1.3.101.110"
_P256_OID = "1.2.840.10045.3.1.7"
_MLKEM768_OID = "2.16.840.1.101.3.4.4.2"  # NIST CSOR id-alg-ml-kem-768


def _scan(tmp_path: Path, files: dict[str, str]) -> dict:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return scan_crypto_to_devsecshield(str(tmp_path), level=4)


def _algorithms(run: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for comp in run["cbom_json"]["components"]:
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") == "algorithm":
            out.setdefault(comp["name"], cp)
    return out


# --------------------------------------------------------------------------- N-Q2-1
def test_oid_resolves_post_quantum_before_curve() -> None:
    # the KEM named with its hybrid partner's curve: never the curve's OID
    assert algorithm_oid("ML-KEM-768", "kem", None, None, "X25519", "768") is None
    assert algorithm_oid("ML-KEM-768", "kem", None, None, "P-256", "768") is None
    assert algorithm_oid("X25519MLKEM768", "kem", None, None, "X25519", "768") is None
    assert algorithm_oid("SecP256r1MLKEM768", "kem", None, None, "P-256") is None
    # pure sets: algid's (NIST CSOR) OIDs
    assert algorithm_oid("ML-KEM-512", "kem") == "2.16.840.1.101.3.4.4.1"
    assert algorithm_oid("ML-KEM-768", "kem") == _MLKEM768_OID
    assert algorithm_oid("ML-KEM-1024", "kem") == "2.16.840.1.101.3.4.4.3"
    assert algorithm_oid("ML-KEM", "kem", None, None, None, "768") == _MLKEM768_OID
    # classical curves keep theirs
    assert algorithm_oid("X25519", "key-agree") == _X25519_OID
    assert algorithm_oid("EC", "pke", None, None, "P-256") == _P256_OID


_AGE_KEYGEN = """package main

const usage = `Usage:
    -pq=false   Generate a classic X25519 key pair, instead of a
                post-quantum hybrid ML-KEM-768 + X25519 one.
`

func main() {}
"""
_AGE_TAGPQ = """package main

const usage = `age-plugin-tagpq: an age plugin for ML-KEM-768 + P-256 post-quantum
hybrid tagged recipients.`

func main() {}
"""
_AGE_TAG = """package tag

import "crypto/mlkem"

func (r *Recipient) size() int {
	encSize := 65
	encSize += mlkem.CiphertextSize768
	return encSize
}
"""


def test_hybrids_are_named_groups_without_a_primitive_oid(tmp_path: Path) -> None:
    run = _scan(
        tmp_path,
        {"keygen.go": _AGE_KEYGEN, "tagpq.go": _AGE_TAGPQ, "tag/tag.go": _AGE_TAG},
    )
    algs = _algorithms(run)
    for group in ("X25519MLKEM768", "SecP256r1MLKEM768"):
        assert group in algs, sorted(algs)
        cp = algs[group]
        assert "oid" not in cp, (group, cp)
        assert cp["algorithmProperties"]["nistQuantumSecurityLevel"] == 3
    # Go crypto/mlkem's sized identifiers name ML-KEM-768, never the research name
    assert "CRYSTALS-Kyber" not in algs
    assert algs["ML-KEM-768"].get("oid") == _MLKEM768_OID
    # no post-quantum asset carries a classical OID
    for name, cp in algs.items():
        if "KEM" in name.upper():
            assert cp.get("oid") not in (_X25519_OID, _P256_OID), (name, cp)


def test_cert_in_oid_check_does_not_count_a_wrong_oid() -> None:
    from aibom.compliance.cert_in.crypto import _make_auto_check
    from aibom.model.component import CryptoAssetComponent
    from aibom.model.result import MetadataComponent, ScanResult

    def asset(name: str, oid: str) -> CryptoAssetComponent:
        return CryptoAssetComponent(
            bom_ref=f"r-{name}",
            name=name,
            properties={"crypto:assetType": "algorithm", "crypto:oid": oid},
        )

    result = ScanResult(
        subject=MetadataComponent(name="s"),
        components=[asset("ML-KEM-768", _X25519_OID), asset("X25519", _X25519_OID)],
    )
    check = _make_auto_check(
        asset_type="algorithm",
        field="crypto:oid",
        missing="nbe",
        rid="T9-Algorithms-OID",
    )
    res = check(result, Requirement("T9-Algorithms-OID", "cert_in_cbom", "OID", "T9"))
    assert res.verdict == "fail", res
    assert "r-ML-KEM-768" in res.refs and "r-X25519" not in res.refs


# --------------------------------------------------------------------------- N-Q2-2
def test_x448_needs_an_api_context() -> None:
    fiat = (
        "package field\n\nfunc add() {\n\tvar x448 uint64\n"
        "\tx447, x448 = bits.Add64(a, b, 0)\n}\n"
    )
    assert "x448" not in {d.key for d in detect_crypto(fiat, "go")}
    use = "package main\n\nfunc f() {\n\tx448.ScalarMult(&out, &k, &u)\n}\n"
    assert "x448" in {d.key for d in detect_crypto(use, "go")}
    java = 'KeyPairGenerator kpg = KeyPairGenerator.getInstance("X448");\n'
    assert "x448" in {d.key for d in detect_crypto(java, "java")}


def test_x448_package_reported_at_scalar_mult(tmp_path: Path) -> None:
    impl = (
        "// Package x448 provides scalar multiplication on curve448.\n"
        "package x448\n\nconst x448Bytes = 56\n\n"
        "func ScalarMult(out, scalar, base *[56]byte) {\n}\n\n"
        "func ScalarBaseMult(out, scalar *[56]byte) {\n}\n"
    )
    fiat = "package field\n\nfunc mul() {\n\tvar x448 uint64\n\t_ = x448\n}\n"
    run = _scan(tmp_path, {"x448.go": impl, "internal/field/fiat.go": fiat})
    rows = [c for c in run["cbom_json"]["components"] if c["name"] == "X448"]
    locations = {
        (o["location"], o.get("line"))
        for c in rows
        for o in (c.get("evidence") or {}).get("occurrences", [])
    }
    assert ("x448.go", 6) in locations, locations
    assert not any(loc.startswith("internal/") for loc, _ in locations), locations


# --------------------------------------------------------------------------- N-Q2-3
_PYJWT_UTILS = """_PEMS = {
    b"CERTIFICATE",
    b"OPENSSH PRIVATE KEY",
    b"DSA PRIVATE KEY",
    b"SSH2 PUBLIC KEY",
}

_SSH_KEY_FORMATS = (
    b"ssh-ed25519",
    b"ssh-rsa",
    b"ssh-dss",
)


def is_ssh_key(key: bytes) -> bool:
    return key.startswith(_SSH_KEY_FORMATS)
"""


def test_ssh_rules_skip_pem_labels_and_key_format_tables(tmp_path: Path) -> None:
    run = _scan(tmp_path, {"jwt/utils.py": _PYJWT_UTILS})
    protocols = [
        c
        for c in run["cbom_json"]["components"]
        if (c.get("cryptoProperties") or {}).get("assetType") == "protocol"
    ]
    assert not protocols, protocols
    assert not any(
        "WEAK_CIPHER_SUITE" in (r.get("finding_codes") or []) for r in run["results"]
    )


def test_real_ssh_suite_still_flagged(tmp_path: Path) -> None:
    code = (
        "import paramiko\nclient = paramiko.SSHClient()\n"
        "client.connect(h, disabled_algorithms="
        '{"kex": ["diffie-hellman-group1-sha1"]})\n'
    )
    run = _scan(tmp_path, {"ssh.py": code})
    assert any(
        "WEAK_CIPHER_SUITE" in (r.get("finding_codes") or []) for r in run["results"]
    )


_JWKS = """import jwt
from .api_jwt import decode_complete as decode_token


class PyJWKClient:
    def get_signing_key_from_jwt(self, token):
        unverified = decode_token(token, options={"verify_signature": False})
        header = unverified["header"]
        return self.get_signing_key(header.get("kid"))
"""
_VERIFY_AFTER = """import jwt


def claims(token, key):
    peek = jwt.decode(token, options={"verify_signature": False})
    kid = peek["kid"]
    return jwt.decode(token, key, algorithms=["RS256"])
"""
_UNVERIFIED = """import jwt


def claims(token):
    data = jwt.decode(token, options={"verify_signature": False})
    return data["sub"]
"""


def test_jwt_header_peek_is_no_jwt_none() -> None:
    assert "jwt-none" not in {d.key for d in detect_crypto(_JWKS, "python")}
    assert "jwt-none" not in {d.key for d in detect_crypto(_VERIFY_AFTER, "python")}
    # an unverified decode whose claims are used stays a JWT-none use
    assert "jwt-none" in {d.key for d in detect_crypto(_UNVERIFIED, "python")}
    # and so does alg=none
    signed = 'import jwt\ntok = jwt.encode(p, None, algorithm="none")\n'
    assert "jwt-none" in {d.key for d in detect_crypto(signed, "python")}


# --------------------------------------------------------------------------- N-Q2-6
def _bom(components: list[dict], deps: list[dict] | None = None) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "component": {"type": "application", "name": "app", "bom-ref": "app"},
            "properties": [{"name": "dss:dependency_graph", "value": "partial"}],
        },
        "components": components,
        "dependencies": deps or [],
    }


def _verdicts(bom: dict) -> dict[str, tuple[str, str]]:
    rep = run_sbom_compliance(
        [],
        sbom_json=bom,
        bom_properties={
            "sbom:vuln_scanner": "grype",
            "sbom:author": "DevSecShield",
            "sbom:timestamp": "2026-12-03T00:00:00Z",
            "sbom:dependency_graph_source": "declared",
        },
    )
    return {
        r["id"]: (r["verdict"], r["evidence"])
        for fw in ("ntia_minimum_elements", "cert_in_sbom")
        for r in rep[fw]["requirements"]
    }


_COMPS = [
    {
        "type": "library",
        "name": "requests",
        "version": "2.31.0",
        "purl": "pkg:pypi/requests@2.31.0",
        "bom-ref": "pkg:pypi/requests@2.31.0",
        "licenses": [{"license": {"id": "Apache-2.0"}}],
        "hashes": [{"alg": "SHA-256", "content": "ab" * 32}],
        "supplier": {"name": "Python Software Foundation"},
    },
    {
        "type": "library",
        "name": "left",
        "version": "1.0.0",
        "purl": "pkg:pypi/left@1.0.0",
        "bom-ref": "pkg:pypi/left@1.0.0",
        "licenses": [{"license": {"id": "LicenseRef-not-declared"}}],
        "supplier": {"name": "PyPI"},
    },
    {
        "type": "library",
        "name": "local-only",
        "version": "0.1",
        "bom-ref": "local-only@0.1",
    },
]


def test_ntia_and_cert_in_agree_with_the_element_table() -> None:
    v = _verdicts(
        _bom(_COMPS, [{"ref": "app", "dependsOn": ["pkg:pypi/requests@2.31.0"]}])
    )
    # licence: 1/3 declared (a not-declared placeholder is no licence)
    # NTIA: a recommended field, shown with its counts outside the score (M5)
    assert v["NTIA-9"][0] == "na" and "Recommended" in v["NTIA-9"][1], v["NTIA-9"]
    assert "1/3" in v["NTIA-9"][1], v["NTIA-9"]
    assert v["T5-Component-License"][0] == "fail", v["T5-Component-License"]
    # hash: 1/3, a counted gap, not "not BOM-evidenceable"
    assert v["NTIA-8"][0] == "na" and "1/3" in v["NTIA-8"][1], v["NTIA-8"]
    assert v["T5-Checksums-or-Hashes"][0] == "fail", v["T5-Checksums-or-Hashes"]
    # unique identifier: purl / CPE / SWID, never a bom-ref
    assert v["NTIA-4"][0] == "fail" and "2/3" in v["NTIA-4"][1], v["NTIA-4"]
    assert v["T5-Unique-Identifier"][0] == "fail", v["T5-Unique-Identifier"]
    # supplier: the registry is no supplier, a purl is no supplier
    assert v["NTIA-1"][0] == "fail" and "1/3" in v["NTIA-1"][1], v["NTIA-1"]
    assert v["T5-Component-Supplier"][0] == "fail", v["T5-Component-Supplier"]
    # dependencies: top-level listed, the rest declared incomplete: NTIA passes (known
    # unknowns), CERT-In counts the gap
    assert v["NTIA-5"][0] == "pass", v["NTIA-5"]
    assert v["T5-Component-Dependencies"][0] == "fail", v["T5-Component-Dependencies"]


def test_complete_sbom_passes() -> None:
    comp = dict(_COMPS[0])
    bom = _bom(
        [comp],
        [{"ref": "app", "dependsOn": [comp["bom-ref"]]}, {"ref": comp["bom-ref"]}],
    )
    bom["metadata"]["properties"] = [
        {"name": "dss:dependency_graph", "value": "complete"}
    ]
    v = _verdicts(bom)
    for rid in (
        "NTIA-1",
        "NTIA-4",
        "T5-Component-License",
        "T5-Unique-Identifier",
        "T5-Component-Supplier",
    ):
        assert v[rid][0] == "pass", (rid, v[rid])


@pytest.mark.parametrize("cpe", ["cpe:2.3:a:psf:requests:2.31.0:*:*:*:*:*:*:*"])
def test_cpe_is_a_unique_identifier(cpe: str) -> None:
    comp = {
        "type": "library",
        "name": "x",
        "version": "1",
        "bom-ref": "x@1",
        "cpe": cpe,
    }
    v = _verdicts(_bom([comp]))
    assert v["NTIA-4"][0] == "pass", v["NTIA-4"]


def test_ntia_dependency_relationship_fails_only_without_edges() -> None:
    """Review 6185634361 M5: NTIA-5 fails only when no relationship is declared."""
    v = _verdicts(_bom(_COMPS))
    assert v["NTIA-5"][0] == "fail" and "0/3" in v["NTIA-5"][1], v["NTIA-5"]
    ntia = {k: x for k, x in v.items() if k.startswith("NTIA-")}
    assert ntia["NTIA-8"][0] == ntia["NTIA-9"][0] == "na"


_JWT_USED_PROBES = {
    # review 6185634361 M2: a bytes / base64 decode is no verified JWT decode
    "latin": (
        "import jwt\n\n\ndef current_user(raw):\n"
        '    claims = jwt.decode(raw, options={"verify_signature": False})\n'
        '    name = claims["name"].encode("latin-1").decode("utf-8")\n'
        '    return claims["sub"], name\n'
    ),
    "b64": (
        "import base64\nimport jwt\n\n\ndef f(token):\n"
        '    payload = jwt.decode(token, options={"verify_signature": False})\n'
        '    blob = base64.b64decode(payload["blob"]).decode()\n'
        "    return blob\n"
    ),
    # a verified decode in a sibling branch does not cover the debug bypass
    "branch": (
        "import jwt\n\n\ndef f(token, key, debug):\n    if debug:\n"
        '        claims = jwt.decode(token, options={"verify_signature": False})\n'
        "    else:\n"
        '        claims = jwt.decode(token, key, algorithms=["HS256"])\n'
        '    return claims["sub"]\n'
    ),
}


@pytest.mark.parametrize("name", sorted(_JWT_USED_PROBES))
def test_unverified_decode_with_used_claims_stays_high(name: str) -> None:
    keys = {d.key for d in detect_crypto(_JWT_USED_PROBES[name], "python")}
    assert "jwt-none" in keys, name
