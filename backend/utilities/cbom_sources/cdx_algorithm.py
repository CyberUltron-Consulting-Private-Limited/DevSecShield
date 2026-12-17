"""CycloneDX 1.6 ``algorithmProperties`` and ``oid`` of an algorithm named by a Sources asset (pre-staging QA 3, N6).

The run CBOM said little about its algorithms (7 of 75 with ``nistQuantumSecurityLevel``, 4 OIDs): the identity came
only from ``algid`` (the single source of algorithm and post-quantum identities), which knows public-key algorithms,
signature schemes and FIPS 203/204/205 sets but not the classical symmetric ciphers and hashes. This module fills the
same fields the code-scan CBOM fills (``aibom.emit.cyclonedx``), from the same public tables:

* ``primitive``, ``oid``, ``parameterSetIdentifier`` and quantum level 0 (a quantum computer breaks it) from algid;
* ``classicalSecurityLevel``: NIST SP 800-57 Part 1 Rev. 5 Table 2 comparable strengths (RSA / DH / DSA by modulus, EC
  by half the field size, AES by key size, SHA-2 / SHA-3 by collision resistance; MD5 18, SHA-1 63 and the legacy
  ciphers as the code scan states them, ``aibom.cbom.strength``);
* ``nistQuantumSecurityLevel`` of a symmetric cipher or hash: the NIST PQC category anchors (AES-128 = 1, SHA-256
  collision = 2, AES-192 = 3, SHA-384 = 4, AES-256 / SHA-512 = 5), 0 for an algorithm broken today (MD5, SHA-1, DES,
  3DES, RC2, RC4), as ``aibom.cbom.pqc.nist_quantum_level``;
* ``oid``: AES (key size and mode), SHA-1 / SHA-2 / SHA-3, MD5, HMAC-SHA-1/2, 3DES-CBC, DES-CBC, RC4 and
  ChaCha20-Poly1305 from the public registries (NIST CSOR, RSA PKCS, RFC 8103), as ``aibom.emit.crypto_oid``;
* ``mode`` and ``padding`` where the name states them.

Only what the name (and the size, curve or mode the asset recorded) pins is returned: a bare "AES" has no key size,
so no strength, level or OID. Pure, no I/O.
"""
from __future__ import annotations

import re
from typing import Any

_MODES = ("GCM", "CCM", "CBC", "ECB", "CTR", "CFB", "OFB", "XTS", "CTS")
_CDX_MODE = {"GCM": "gcm", "CCM": "ccm", "CBC": "cbc", "ECB": "ecb", "CTR": "ctr", "CFB": "cfb", "OFB": "ofb"}
_AES_BASE = {128: 0, 192: 20, 256: 40}
_AES_MODE = {"ECB": 1, "CBC": 2, "OFB": 3, "CFB": 4, "GCM": 6, "CCM": 7}
_SYMMETRIC_LEVEL = {128: 1, 192: 3, 256: 5}
# digest -> (classical collision strength, quantum category, OID); MD5 / SHA-1 / MD4 as attacked today (category 0)
_HASHES = {
    "MD4": (2, 0, "1.2.840.113549.2.4"),
    "MD5": (18, 0, "1.2.840.113549.2.5"),
    "SHA1": (63, 0, "1.3.14.3.2.26"),
    "SHA224": (112, None, "2.16.840.1.101.3.4.2.4"),
    "SHA256": (128, 2, "2.16.840.1.101.3.4.2.1"),
    "SHA384": (192, 4, "2.16.840.1.101.3.4.2.2"),
    "SHA512": (256, 5, "2.16.840.1.101.3.4.2.3"),
    "SHA3224": (112, None, "2.16.840.1.101.3.4.2.7"),
    "SHA3256": (128, 2, "2.16.840.1.101.3.4.2.8"),
    "SHA3384": (192, 4, "2.16.840.1.101.3.4.2.9"),
    "SHA3512": (256, 5, "2.16.840.1.101.3.4.2.10"),
}
_HMAC_OID = {"SHA1": "1.2.840.113549.2.7", "SHA224": "1.2.840.113549.2.8", "SHA256": "1.2.840.113549.2.9",
             "SHA384": "1.2.840.113549.2.10", "SHA512": "1.2.840.113549.2.11"}
# SP 800-57 Table 2: modulus -> strength (RSA, DH, DSA); descending, the first the key meets wins
_MODULUS = ((15360, 256), (7680, 192), (3072, 128), (2048, 112), (1024, 80), (768, 64), (512, 56))
# a curve that names its own strength (Edwards / Montgomery / NIST / SEC curves)
_CURVE_STRENGTH = {"ED25519": 128, "X25519": 128, "CURVE25519": 128, "ED448": 224, "X448": 224, "P256": 128,
                   "P384": 192, "P521": 256, "P224": 112, "P192": 96, "SECP256R1": 128, "SECP384R1": 192,
                   "SECP521R1": 256, "PRIME256V1": 128, "SECP256K1": 128}
# a signature scheme written as <digest>WITH<key algorithm>: its canonical (algid) name
_COMPOSITE = re.compile(r"^(SHA1|SHA224|SHA256|SHA384|SHA512|MD5)WITH(RSA|RSAENCRYPTION|ECDSA)$")


def _flat(text: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", text.upper())


def _bits(text: str) -> int | None:
    found = re.search(r"(?<!\d)(128|192|256|512)(?!\d)", text)
    return int(found.group(1)) if found else None


def _mode(upper: str) -> str | None:
    for mode in _MODES:
        if re.search(rf"(?<![A-Z]){mode}(?![A-Z])", upper):
            return mode
    return "XTS" if upper.startswith("XTS") else None


def _modulus_strength(bits: int | None) -> int | None:
    if not bits:
        return None
    for floor, strength in _MODULUS:
        if bits >= floor:
            return strength
    return None


def _symmetric(upper: str, flat: str, key_size: int | None, mode: str | None) -> dict[str, Any] | None:
    mode = mode or _mode(upper)
    if "CHACHA20" in flat:
        aead = "POLY1305" in flat
        return {"primitive": "ae" if aead else "stream-cipher", "parameterSetIdentifier": "256",
                "classicalSecurityLevel": 256, "nistQuantumSecurityLevel": 5,
                **({"oid": "1.2.840.113549.1.9.16.3.18"} if aead else {})}
    if flat.startswith(("3DES", "TDEA", "DESEDE", "TRIPLEDES")) or "DESEDE3" in flat or "DES3" in flat:
        # SP 800-57 Pt 1 r5 Table 2: three-key TDEA 112, two-key TDEA (a 112 / 128-bit key) at most 80 (review
        # 6151264901 n1)
        strength = 80 if key_size in (112, 128) else 112
        out: dict[str, Any] = {"primitive": "block-cipher", "classicalSecurityLevel": strength,
                               "nistQuantumSecurityLevel": 0}
        if mode:
            out["mode"] = _CDX_MODE.get(mode, "other")
        if mode == "CBC":
            out["oid"] = "1.2.840.113549.3.7"
        return out
    if flat.startswith("DES"):
        out = {"primitive": "block-cipher", "parameterSetIdentifier": "56", "classicalSecurityLevel": 56,
               "nistQuantumSecurityLevel": 0}
        if mode:
            out["mode"] = _CDX_MODE.get(mode, "other")
        if mode == "CBC":
            out["oid"] = "1.3.14.3.2.7"
        return out
    if flat.startswith(("RC4", "ARCFOUR", "ARC4")):
        return {"primitive": "stream-cipher", "classicalSecurityLevel": 128, "nistQuantumSecurityLevel": 0,
                "oid": "1.2.840.113549.3.4"}
    if flat.startswith("RC2"):
        return {"primitive": "block-cipher", "classicalSecurityLevel": 64, "nistQuantumSecurityLevel": 0}
    if flat.startswith(("ARIA", "CAMELLIA")):
        # 128-bit block ciphers with AES's key sizes (RFC 5794, RFC 3713): the same SP 800-57 strength and NIST PQC
        # category anchors by key size as AES (staging QA round 3 / 4 q2 m-Q2-12: no quantum level)
        bits = _bits(upper)
        if bits is None and key_size in _AES_BASE:
            bits = key_size
        out = {"primitive": "ae" if mode in ("GCM", "CCM") else "block-cipher"}
        if mode:
            out["mode"] = _CDX_MODE.get(mode, "other")
        if bits in _AES_BASE:
            out["parameterSetIdentifier"] = str(bits)
            out["classicalSecurityLevel"] = bits
            out["nistQuantumSecurityLevel"] = _SYMMETRIC_LEVEL[bits]
        return out
    if not (flat.startswith("AES") or "XTSAES" in flat):
        return None
    bits = _bits(upper.replace("PLAIN64", ""))
    if bits is None and key_size in (128, 192, 256, 512):
        bits = key_size
    if mode == "XTS" and bits == 512:
        bits = 256  # an XTS key is two AES keys: a 512-bit dm-crypt key is AES-256-XTS
    out = {"primitive": "ae" if mode in ("GCM", "CCM") else "block-cipher"}
    if mode:
        out["mode"] = _CDX_MODE.get(mode, "other")
    if bits in _AES_BASE:
        out["parameterSetIdentifier"] = str(bits)
        out["classicalSecurityLevel"] = bits
        out["nistQuantumSecurityLevel"] = _SYMMETRIC_LEVEL[bits]
        if mode in _AES_MODE:
            out["oid"] = f"2.16.840.1.101.3.4.1.{_AES_BASE[bits] + _AES_MODE[mode]}"
    return out


def _hash_or_mac(flat: str) -> dict[str, Any] | None:
    if flat.startswith("HMAC"):
        digest = flat[4:].replace("WITH", "")
        out: dict[str, Any] = {"primitive": "mac"}
        if digest in _HMAC_OID:
            out["oid"] = _HMAC_OID[digest]
        return out
    if flat in _HASHES:
        strength, level, oid = _HASHES[flat]
        out = {"primitive": "hash", "classicalSecurityLevel": strength, "oid": oid}
        if level is not None:
            out["nistQuantumSecurityLevel"] = level
        return out
    return None


def describe(name: Any, *, key_size: int | None = None, curve: str | None = None,
             mode: str | None = None) -> dict[str, Any]:
    """``algorithmProperties`` fields plus ``oid`` for the algorithm ``name`` (module docstring); {} when unknown."""
    from backend.utilities.cbom_sources import algid

    text = str(name or "").strip()
    if not text:
        return {}
    upper, flat = text.upper(), _flat(text)
    size = key_size if isinstance(key_size, int) and not isinstance(key_size, bool) and key_size > 0 else None
    composite = _COMPOSITE.match(flat)
    if composite:  # SHA256WITHRSA -> sha256WithRSAEncryption, SHA256WITHECDSA -> ecdsa-with-SHA256
        digest, key = composite.groups()
        text = (f"{digest.lower()}WithRSAEncryption" if key.startswith("RSA") else
                f"ecdsa-with-{digest}")
    out = _symmetric(upper, flat, size, (mode or "").upper() or None) or _hash_or_mac(flat) or {}
    ident = algid.resolve(text)
    if ident is not None:
        if ident.primitive and "primitive" not in out:
            out["primitive"] = ident.primitive
        oid = ident.oid
        if not oid and ident.family_label and ident.name and re.fullmatch(
                rf"{re.escape(ident.family_label)}[-_ ]?\d+", ident.name, re.IGNORECASE):
            family = algid.resolve(ident.family_label)
            oid = family.oid if family is not None else None
        if oid and "oid" not in out:
            out["oid"] = oid
        if ident.quantum == "vulnerable":
            out["nistQuantumSecurityLevel"] = 0
        elif ident.nist_category is not None:
            out.setdefault("nistQuantumSecurityLevel", ident.nist_category)
        if ident.parameter_set:
            out.setdefault("parameterSetIdentifier", ident.parameter_set)
        family = ident.family_label or ""
        bits = size or ident.key_size
        if family in ("RSA", "DH", "DSA") and "classicalSecurityLevel" not in out:
            strength = _modulus_strength(size or ident.key_size)
            if strength:
                out["classicalSecurityLevel"] = strength
                out.setdefault("parameterSetIdentifier", str(size or ident.key_size))
        elif family in ("EC", "ECDSA", "ECDH", "ED25519", "ED448", "X25519", "X448", "SM2"):
            named = _CURVE_STRENGTH.get(_flat(curve or "")) or _CURVE_STRENGTH.get(family) or \
                _CURVE_STRENGTH.get(_flat(ident.name or ""))
            if named:
                out["classicalSecurityLevel"] = named
            elif bits and family in ("EC", "ECDSA", "ECDH", "SM2"):
                out["classicalSecurityLevel"] = bits // 2
    if curve and "curve" not in out and (ident is None or ident.family_label in (
            "EC", "ECDSA", "ECDH", "ED25519", "ED448", "X25519", "X448", "SM2")):
        out["curve"] = curve
    if "padding" not in out:
        if "OAEP" in flat:
            out["padding"] = "oaep"
        elif "PKCS1" in flat and "RSA" in flat:
            out["padding"] = "pkcs1v15"
    return out


_TLS13 = re.compile(r"^TLS_(AES_128_GCM|AES_256_GCM|AES_128_CCM(?:_8)?|CHACHA20_POLY1305)_(SHA256|SHA384)$")
_SUITE_HASH = {"SHA": "SHA-1", "SHA256": "SHA-256", "SHA384": "SHA-384", "MD5": "MD5"}
_KX = {"ECDHE": "key-agree", "DHE": "key-agree", "ECDH": "key-agree", "DH": "key-agree", "RSA": "pke"}
_AUTH = {"RSA": "RSA", "ECDSA": "ECDSA", "DSS": "DSA"}


def _suite_cipher(text: str) -> str | None:
    """IANA cipher token -> algorithm name: AES_128_GCM -> AES-128-GCM, 3DES_EDE_CBC -> 3DES-CBC, RC4_128 -> RC4."""
    if text.startswith("NULL"):
        return None
    if text == "CHACHA20_POLY1305":
        return "ChaCha20-Poly1305"
    if text.startswith("3DES_EDE"):
        return "3DES-CBC"
    if text.startswith("RC4"):
        return "RC4"
    if text.startswith("AES_"):
        parts = text.split("_")
        return "-".join(parts[:3]) if len(parts) >= 3 else "-".join(parts)
    if text.startswith("DES40"):
        return "DES-CBC"
    return text.replace("_", "-")


def suite_algorithms(name: Any) -> list[tuple[str, str]]:
    """The algorithms an IANA TLS cipher suite is made of, as (name, CycloneDX primitive): key exchange,
    authentication, cipher, and the MAC / PRF hash. [] for a name that is not an IANA ``TLS_`` suite."""
    text = str(name or "").strip().upper()
    found = _TLS13.match(text)
    if found:
        return [(_suite_cipher(found.group(1)) or found.group(1), "ae"), (_SUITE_HASH[found.group(2)], "hash")]
    if not text.startswith("TLS_") or "_WITH_" not in text:
        return []
    left, right = text[4:].split("_WITH_", 1)
    tokens = left.split("_")
    out: list[tuple[str, str]] = []
    kx = tokens[0]
    if kx in _KX:
        out.append((kx, _KX[kx]))
    auth = tokens[1] if len(tokens) > 1 else ("RSA" if kx == "RSA" else None)
    if auth in _AUTH and not (kx == "RSA" and auth == "RSA" and len(tokens) == 1):
        out.append((_AUTH[auth], "signature"))
    pieces = right.split("_")
    digest = _SUITE_HASH.get(pieces[-1]) if pieces else None
    cipher = _suite_cipher("_".join(pieces[:-1] if digest else pieces))
    if cipher:
        primitive = describe(cipher).get("primitive") or "block-cipher"
        out.append((cipher, primitive))
    if digest:
        out.append((digest, "hash"))
    return list(dict.fromkeys(out))


__all__ = ["describe", "suite_algorithms"]
