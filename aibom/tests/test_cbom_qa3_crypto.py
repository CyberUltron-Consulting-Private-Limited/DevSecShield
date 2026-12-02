"""Pre-staging QA 3 (local stack 3, 1 Dec 2026): Edwards / Montgomery curves,
CERT-In Table 9 OID and mode, CNSA 2.0 dates.

* N1: an Ed448 usage on a line that also names Ed25519 (pyjwt
  ``crv = "Ed25519" if ... else "Ed448"``) was emitted with curve Ed25519 and OID
  1.3.101.112. The curve of Ed25519 / Ed448 / X25519 / X448 is the algorithm itself,
  and the OID comes from the algorithm (algid), never from another curve on the line.
* Q2-04: CERT-In T9 "Algorithm OID" and "Mode" were "not BOM-evidenceable" although
  the inventory carries OIDs and modes; they pass with counts when the inventory
  carries the fact, and stay not BOM-evidenceable only when no asset does.
* N15: the engine's CNSA 2.0 sentence labels its two dates per category (support and
  prefer by / exclusively use by).
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aibom.cbom.pipeline import scan_crypto
from aibom.emit.crypto_oid import algorithm_oid
from aibom.emit.cyclonedx import emit_cyclonedx
from aibom.emit.validate import validate_cyclonedx

_EDWARDS = {
    "Ed25519": "1.3.101.112",
    "Ed448": "1.3.101.113",
    "X25519": "1.3.101.110",
    "X448": "1.3.101.111",
}

# pyjwt jwt/algorithms.py (the QA repo): one line names both Edwards curves
_PY = '''\
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.ed448 import (
    Ed448PrivateKey, Ed448PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x448 import X448PrivateKey


def to_jwk(key):
    crv = "Ed25519" if isinstance(key, Ed25519PublicKey) else "Ed448"
    return crv


def sign(msg):
    a = Ed25519PrivateKey.generate()
    b = Ed448PrivateKey.generate()
    return a.sign(msg), b.sign(msg)


def agree(peer):
    x = X25519PrivateKey.generate()
    y = X448PrivateKey.generate()
    return x.exchange(peer), y.exchange(peer)
'''


@pytest.fixture(scope="module")
def bom(tmp_path_factory: pytest.TempPathFactory) -> dict:
    root: Path = tmp_path_factory.mktemp("edwards")
    (root / "keys.py").write_text(_PY, encoding="utf-8")
    return emit_cyclonedx(scan_crypto(str(root)))


def _algorithms(bom: dict, name: str) -> list[dict]:
    return [
        c
        for c in bom["components"]
        if c.get("name") == name
        and (c.get("cryptoProperties") or {}).get("assetType") == "algorithm"
    ]


@pytest.mark.parametrize("name", sorted(_EDWARDS))
def test_edwards_curve_and_oid_are_the_algorithms_own(bom: dict, name: str) -> None:
    comps = _algorithms(bom, name)
    assert comps, f"{name} not inventoried"
    for comp in comps:
        cp = comp["cryptoProperties"]
        assert cp["algorithmProperties"].get("curve") == name, (name, cp)
        assert cp.get("oid") == _EDWARDS[name], (name, cp)
        props = {p["name"]: p["value"] for p in comp.get("properties") or []}
        assert props.get("crypto:curve") == name
        assert props.get("crypto:oid") == _EDWARDS[name]


def test_edwards_bom_validates(bom: dict) -> None:
    assert validate_cyclonedx(bom) == []


@pytest.mark.parametrize("name", sorted(_EDWARDS))
def test_oid_table_prefers_the_algorithm_over_a_foreign_curve(name: str) -> None:
    other = "Ed25519" if name != "Ed25519" else "Ed448"
    assert algorithm_oid(name, "signature", None, None, other) == _EDWARDS[name]
    assert algorithm_oid(name) == _EDWARDS[name]


def test_curve_regex_knows_448() -> None:
    from aibom.cbom.rules import extract_curve

    assert extract_curve('crv = "Ed448"') == "Ed448"
    assert extract_curve("agreement = X448()") == "X448"
    assert extract_curve("curve = 'Curve448'") == "Curve448"


# ------------------------------------------------------------- Q2-04 CERT-In T9
def _certin(result) -> dict[str, dict]:
    from aibom.cbom.compliance import run_cbom_compliance

    blob = run_cbom_compliance(result)
    return {r["id"]: r for r in blob["cert_in_cbom"]["requirements"]}


def _app():
    return scan_crypto(
        str(Path(__file__).parent / "fixtures" / "synthetic-crypto-app")
    )


def test_certin_oid_passes_with_counts_when_the_inventory_carries_oids() -> None:
    result = _app()
    algos = [
        c
        for c in result.components
        if c.kind == "crypto_asset"
        and (c.properties or {}).get("crypto:assetType") == "algorithm"
    ]
    with_oid = [c for c in algos if (c.properties or {}).get("crypto:oid")]
    # the fixture is partial, as the QA repo was
    assert with_oid and len(with_oid) < len(algos)
    row = _certin(result)["T9-Algorithms-OID"]
    assert row["verdict"] == "pass", row
    assert f"{len(with_oid)}/{len(algos)}" in row["evidence"], row
    assert "does not resolve to one OID" in row["evidence"], row


def test_certin_mode_passes_with_counts_when_block_ciphers_state_a_mode() -> None:
    result = _app()
    row = _certin(result)["T9-Algorithms-Mode"]
    assert row["verdict"] == "pass", row
    assert "/" in row["evidence"] and "mode" in row["evidence"], row


def test_certin_oid_stays_not_evidenceable_without_any_oid() -> None:
    from aibom.model.component import CryptoAssetComponent
    from aibom.model.result import ScanResult

    comp = CryptoAssetComponent(
        name="AES", bom_ref="a",
        properties={
            "crypto:assetType": "algorithm",
            "crypto:primitive": "block-cipher",
        },
    )
    result = ScanResult(subject={"name": "q2-04"}, components=[comp])
    rows = _certin(result)
    assert rows["T9-Algorithms-OID"]["verdict"] == "not_bom_evidenceable"
    assert rows["T9-Algorithms-Mode"]["verdict"] == "not_bom_evidenceable"


# ------------------------------------------------------------- N15 CNSA 2.0 labels
def test_cnsa_sentence_labels_prefer_and_exclusive_dates() -> None:
    from aibom.cbom import pqc

    text = pqc._CNSA_TIMELINE
    assert "prefer by" in text and "exclusively by" in text, text
    for pair in ("2025/2030", "2026/2030", "2027/2033"):
        assert pair in text, text
    assert "2035" in text


# ------------------------------------------------- review 6151264901 m1: OID gaps
def test_des_modes_have_their_oiw_oids() -> None:
    assert algorithm_oid("DES-ECB", "block-cipher", None, "ECB") == "1.3.14.3.2.6"
    assert algorithm_oid("DES-CBC", "block-cipher", None, "CBC") == "1.3.14.3.2.7"
    assert algorithm_oid("DES", "block-cipher", None, None) is None


def test_certin_oid_is_not_a_pass_when_an_asset_lacks_the_oid_it_resolves_to() -> None:
    from aibom.model.component import CryptoAssetComponent
    from aibom.model.result import ScanResult

    def algo(ref: str, name: str, **props: str) -> CryptoAssetComponent:
        return CryptoAssetComponent(
            name=name,
            bom_ref=ref,
            properties={"crypto:assetType": "algorithm", **props},
        )

    sha = algo("a", "SHA-256", **{"crypto:primitive": "hash",
                                 "crypto:oid": "2.16.840.1.101.3.4.2.1"})
    # DES-ECB resolves to desECB, but the scan did not stamp it: a gap, not a pass
    des = algo("b", "DES-ECB", **{"crypto:primitive": "block-cipher",
                                  "crypto:mode": "ECB"})
    aes = algo("c", "AES", **{"crypto:primitive": "block-cipher"})  # nothing to pin
    rows = _certin(ScanResult(subject={"name": "m1"}, components=[sha, des, aes]))
    row = rows["T9-Algorithms-OID"]
    assert row["verdict"] == "not_bom_evidenceable", row
    assert list(row["refs"]) == ["b"], row
    ok = _certin(ScanResult(subject={"name": "m1"}, components=[sha, aes]))
    assert ok["T9-Algorithms-OID"]["verdict"] == "pass"
    evidence = ok["T9-Algorithms-OID"]["evidence"]
    assert "1/2 algorithm asset(s) carry crypto:oid" in evidence


def test_engine_stamps_des_ecb_oid(tmp_path: Path) -> None:
    (tmp_path / "Des.java").write_text(
        'import javax.crypto.Cipher;\nclass D { Cipher c() throws Exception {\n'
        '  return Cipher.getInstance("DES/ECB/PKCS5Padding"); } }\n',
        encoding="utf-8",
    )
    bom = emit_cyclonedx(scan_crypto(str(tmp_path)))
    des = [
        c for c in bom["components"] if c.get("name", "").upper().startswith("DES")
    ]
    assert des and all(
        (c.get("cryptoProperties") or {}).get("oid") == "1.3.14.3.2.6" for c in des
    ), des
