"""Post-quantum and risk posture of one collection run, computed from the stored assets (no model, no network).

* PQC class per asset: quantum-vulnerable (Shor breaks it), hybrid (a post-quantum key exchange is accepted next to
  the classical one), quantum-safe (symmetric, hash or post-quantum), grover-weakened (128-bit symmetric keys),
  not-applicable (inventory without a public-key algorithm, such as a database setting).
* PQC readiness: share of assets with a quantum verdict that are not quantum-vulnerable (the one definition every CBOM
  view uses: ``cbom_metrics.quantum_readiness_pct``).
* Harvest-now-decrypt-later (HNDL): endpoints whose key exchange is quantum-vulnerable; traffic recorded today can be
  decrypted later. Certificates and signatures are not HNDL (a forged signature in future does not reveal past data).
* Mosca: data must stay secret for X years, migration takes Y years, a quantum computer arrives in Z years.
  X + Y > Z means data is already at risk. The team sets X, Y and Z; there is no built-in Z.
* Risk score per asset: impact weight x the source's business criticality x its internet exposure. Criticality and the
  exposure override are read from the job (snapshotted when the run was created), so later edits never re-score an old
  run; jobs created before the snapshot existed fall back to the source's current values.
* Compliance: which regulatory clauses (from the knowledge base) the run's findings touch.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import re
import threading
from collections import Counter, OrderedDict, defaultdict
from typing import Any, Callable, Iterable, Mapping

from sqlalchemy import func, or_
from sqlmodel import Session, select

from backend.new_models import (
    CbomCollectedAsset,
    CbomCollectionJob,
    CbomCollectionSource,
    CbomScanNode,
)
from backend.utilities.cbom_sources import agility as AGILITY
from backend.utilities.cbom_sources import algid, crypto_kb
from backend.utilities.cbom_sources import clause_evidence as CE
from backend.utilities.cbom_sources import regulated_entity as REG_ENTITY
from backend.utilities.cbom_sources import standards as STD
from backend.utilities.cbom_sources.cbom_metrics import quantum_readiness_pct
from backend.utilities.cbom_sources.classify import (
    KEX_PRIMITIVES,
    aws_pq_policy_groups,
    cert_identity_input,
    kex_identity,
    pq_kex_evidence,
    pq_key_exchange,
)

IN_TRANSIT = {"tls_endpoint", "ssh_endpoint", "ssh_server_config", "database_tls", "load_balancer_tls", "cdn_tls",
              "api_tls", "k8s_ingress_tls"}
IMPACT_WEIGHT = {"Critical": 10.0, "High": 7.0, "Medium": 4.0, "Low": 1.0}
CRITICALITY = {"low": 0.5, "medium": 1.0, "high": 1.5, "critical": 2.0}
# Internet exposure multiplier: a weakness anyone on the internet can reach ranks 1.5x. Internal and unknown are
# neutral (1.0), so a missing exposure fact never LOWERS a risk; only a positive internet signal raises it.
EXPOSURE_FACTOR = {"internet": 1.5, "internal": 1.0, "unknown": 1.0}
EXPOSURES = tuple(EXPOSURE_FACTOR)
PQC_CLASSES = ("quantum-vulnerable", "hybrid", "quantum-safe", "grover-weakened", "unknown", "not-applicable",
               "deprecated")
# the classes with a quantum verdict: the readiness denominator (``unknown`` and ``not-applicable`` are outside it)
JUDGED_CLASSES = ("quantum-vulnerable", "hybrid", "quantum-safe", "grover-weakened")
# Bumped whenever a class rule changes: the export serial and ``zs:pqc_class_model`` carry it, so a re-export whose
# classes changed is a new BOM (CB-18 ST-A). pc-1: dev before CB-18; pc-2: the ``unknown`` class, hybrid only with an
# identified post-quantum component, the read-elsewhere rule.
# pc-3: ``deprecated`` (SOW D12): a not-applicable asset whose algorithm NIST SP 800-131A disallows (DES, Triple DES,
# RC4, MD5 ...) is shown in the class the quantum risk grade reads (``graded_class``), on every surface.
PQC_CLASS_MODEL = "pc-3"

# Why an asset has its class (``pqc_class_basis``): one code per rule of ``classify_pqc``, with the sentence the drawer,
# the export and the posture card show.
CLASS_BASIS: dict[str, tuple[str, str]] = {
    "shor_breaks": ("quantum-vulnerable", "RSA, elliptic-curve or Diffie-Hellman: a large quantum computer breaks it"),
    "grover_128_bit": ("grover-weakened", "A symmetric key of 128 bits or less (AES-128, Triple DES): not broken by a "
                                          "quantum computer, a smaller margin against quantum search (Grover)"),
    "symmetric_not_shor": ("quantum-safe", "A symmetric key of 192 bits or more, a MAC or a hash: a quantum computer "
                                           "does not break it (Shor does not apply; Grover only halves the margin)"),
    "pq_kex_accepted": ("hybrid", "A named post-quantum key-exchange group is accepted next to the classical one"),
    "hybrid_construction": ("hybrid", "A hybrid or composite construction whose post-quantum component is identified; "
                                      "classical public-key cryptography is still part of it"),
    "pq_with_classical": ("hybrid", "An identified post-quantum key exchange is offered next to a classical one"),
    "pq_or_symmetric": ("quantum-safe", "Post-quantum, symmetric or hash cryptography"),
    "algorithm_unknown": ("unknown", "The collector could not identify the algorithm"),
    "key_unidentified": ("unknown", "The key's algorithm identifier is one the product does not know (for example an "
                                    "OID in a private arc)"),
    "key_encrypted": ("unknown", "The key file is passphrase-protected, so its algorithm was not read"),
    "key_format_unread": ("unknown", "The key file could not be parsed"),
    "not_readable": ("unknown", "The file could not be read (permissions)"),
    "no_tls_handshake": ("unknown", "No TLS handshake completed: not TLS, no common parameters, or the server needs a "
                                    "server name (SNI)"),
    "kex_not_read": ("unknown", "The key exchange was not read"),
    "pq_component_unidentified": ("unknown", "A hybrid or composite identifier whose post-quantum component is not "
                                             "identified (an arc prefix or a name marker only)"),
    "pq_group_unnamed": ("unknown", "A post-quantum key exchange was reported without naming the group"),
    "no_public_key": ("not-applicable", "Settings and inventory with no public-key algorithm"),
    "no_tls_in_use": ("not-applicable", "No TLS in use (plaintext only)"),
    "trust_store_summary": ("not-applicable", "A CA bundle summary (inventory, one row per bundle)"),
    "no_key_material": ("not-applicable", "No key or certificate was found in the file"),
    "kex_judged_elsewhere": ("not-applicable", "The key exchange is judged on another row (the database's TLS endpoint, "
                                               "the gateway's first IKE port) or is outside this source (ingress)"),
    "read_elsewhere": ("not-applicable", "Another collector of the same run read this object and judged it"),
    "sp800_131a_disallowed": ("deprecated", "No public-key algorithm, and NIST SP 800-131A disallows the algorithm "
                                            "(DES, Triple DES, RC4, MD5 ...): outside readiness, graded separately "
                                            "(Q1 internet-facing, else Q2)"),
}
_CERT_TYPES = frozenset({"certificate", "k8s_tls_secret", "iam_certificate", "cloud_ca", "k8s_certificate",
                         "ca_authority", "public_key"})
_PRIVATE_KEY_TYPES = frozenset({"private_key", "ssh_host_key", "signing_key"})
_KEY_TYPES = _CERT_TYPES | _PRIVATE_KEY_TYPES | {"kms_key", "managed_key"}
_TLS_TYPES = frozenset({"tls_endpoint", "load_balancer_tls", "cdn_tls", "api_tls"})
_KEX_ELSEWHERE_TYPES = frozenset({"database_tls", "k8s_ingress_tls"})
_SSH_TYPES = frozenset({"ssh_endpoint", "ssh_server_config"})
_UNNAMED = ("marker", "oid-prefix", "fallback")  # algid hits that name no table row


def _named_pq(found: algid.Identity | None) -> bool:
    """A post-quantum identity algid knows by a table row (not a marker or arc-prefix hit)."""
    return found is not None and found.quantum == "safe" and bool(found.name) and found.matched_by not in _UNNAMED


def _pq_component_named(found: algid.Identity) -> bool:
    """A hybrid or composite identity whose post-quantum component resolves to a table row (EC-1)."""
    return found.matched_by not in ("oid-prefix",) and any(_named_pq(algid.resolve(c)) for c in found.components)


def _names(value: Any) -> list[str]:
    if isinstance(value, str):
        return [v.strip() for v in value.split(",") if v.strip()]
    if isinstance(value, (list, tuple)):
        return [str(v).strip() for v in value if isinstance(v, (str, int)) and str(v).strip()]
    return []


def _list_class(identities: list[algid.Identity | None], pq_flag: bool) -> tuple[str, str]:
    """The class of a key-exchange list (SSH kex methods, IKE groups) judged quantum-safe by the classifier."""
    pq = [f for f in identities if f is not None and f.quantum in ("safe", "hybrid")
          and f.primitive in KEX_PRIMITIVES]
    if any(f.construction in ("hybrid", "composite") and _pq_component_named(f) for f in pq):
        return "hybrid", "hybrid_construction"
    named = [f for f in pq if f.construction not in ("hybrid", "composite") and _named_pq(f)]
    if named:
        classical = any(f is not None and f.quantum == "vulnerable" for f in identities)
        return ("hybrid", "pq_with_classical") if classical else ("quantum-safe", "pq_or_symmetric")
    if pq or pq_flag:
        return "unknown", "pq_component_unidentified" if pq else "pq_group_unnamed"
    return "quantum-safe", "pq_or_symmetric"


def _safe_class(asset_type: str, algorithm: Any, facts: dict[str, Any]) -> tuple[str, str]:
    """``quantum_vulnerable is False``: hybrid only with an identified post-quantum component, else unknown (EC-1); a
    pure post-quantum or symmetric identity is quantum-safe."""
    if asset_type in _TLS_TYPES or asset_type in _KEX_ELSEWHERE_TYPES:
        if pq_kex_evidence(facts):  # the raw facts, as stored: classify reads the same evidence (CB-04)
            groups = [facts.get(k) for k in ("negotiated_group", "pq_group", "group")] + _names(facts.get("groups"))
            groups += aws_pq_policy_groups(facts)  # an AWS PQ policy names its groups in AWS's documentation (algid)
            if any(pq_key_exchange(g, "tls_group") and _named_pq_kex(g) for g in groups):
                return "hybrid", "pq_kex_accepted"
            return "unknown", "pq_group_unnamed"
        return "quantum-safe", "pq_or_symmetric"
    if asset_type in _SSH_TYPES or (asset_type == "appliance_config" and facts.get("kind") == "ssh"):
        kex = _names(facts.get("kex")) or _names(facts.get("kexalgorithms"))
        return _list_class([algid.ssh_kex(k) or algid.resolve(k) for k in kex], False)
    if asset_type == "ike_endpoint":
        v2 = facts.get("ikev2") if isinstance(facts.get("ikev2"), dict) else {}
        pq = v2.get("pq") if isinstance(v2.get("pq"), dict) else {}
        method = pq.get("method")
        found = (algid.resolve(method, "ike_ke") or algid.resolve(method)) if isinstance(method, str) else None
        if _named_pq(found) or (found is not None and _pq_component_named(found)):
            return "hybrid", "pq_with_classical"  # RFC 9370: an additional key exchange after the classical one
        return ("unknown", "pq_group_unnamed") if pq.get("supported") is True else ("quantum-safe", "pq_or_symmetric")
    if asset_type == "appliance_config" and facts.get("kind") == "ike_policy":
        groups = _names(facts.get("groups"))
        ids = [_ike_group(g) for g in groups]
        return _list_class(ids, facts.get("pq") is True)
    if asset_type in _KEY_TYPES:
        subject = cert_identity_input(algorithm, facts)
        if asset_type == "kms_key" and facts.get("key_spec") and facts.get("key_spec") != "SYMMETRIC_DEFAULT":
            spec = algid.aws("kms", "KeySpec", facts.get("key_spec"))
            subject = spec.name if spec is not None else facts.get("key_spec")
        found = algid.resolve(subject) if isinstance(subject, str) else None
        if found is not None and found.construction in ("hybrid", "composite"):
            return ("hybrid", "hybrid_construction") if _pq_component_named(found) else \
                ("unknown", "pq_component_unidentified")
        if found is not None and found.matched_by == "oid-prefix":
            return "unknown", "pq_component_unidentified"  # an OID in a post-quantum arc that no table row names
    return "quantum-safe", "pq_or_symmetric"


def _named_pq_kex(group: Any) -> bool:
    found = kex_identity(group, "tls_group")
    if found is None:
        return False
    return _named_pq(found) or (found.construction in ("hybrid", "composite") and _pq_component_named(found))


def _ike_group(group: str) -> algid.Identity | None:
    m = re.fullmatch(r"(?i)group\s*(\d+)", group.strip())
    if m:
        return algid.ike_ke(int(m.group(1)))
    return algid.resolve(group, "ike_ke") or algid.resolve(group)


def _key_evidence(facts: dict[str, Any], algorithm: Any) -> str | None:
    """Why a certificate or key row with no verdict is ``unknown`` (FP-4, EC-2): the basis, or None when the row holds
    no key material (no certificate found, an empty authorized_keys, an unparsed Kubernetes secret)."""
    if facts.get("encrypted") is True:
        return "key_encrypted"
    if algorithm or facts.get("key_alg") or facts.get("key_alg_oid"):
        return "key_unidentified"
    if facts.get("readable") is False:
        return "not_readable"
    return None


def _unread_class(asset_type: str, algorithm: Any, facts: dict[str, Any]) -> tuple[str, str]:
    """``quantum_vulnerable is None``: ``unknown`` when public-key cryptography is there but was not identified or not
    read; ``not-applicable`` otherwise (SPEC §3.3 with review changes FP-3, FP-4, FP-6, EC-2)."""
    if facts.get("algorithm_unknown"):
        return "unknown", "algorithm_unknown"
    if asset_type == "certificate" and facts.get("trust_store"):
        return "not-applicable", "trust_store_summary"
    if asset_type in _PRIVATE_KEY_TYPES:  # the type itself says a private key is there (EC-2)
        if facts.get("parsed") is False and not facts.get("encrypted") and facts.get("readable") is not False:
            return "unknown", "key_format_unread"
        return "unknown", _key_evidence(facts, algorithm) or "key_format_unread"
    if asset_type in _CERT_TYPES:
        basis = _key_evidence(facts, algorithm)
        return ("unknown", basis) if basis else ("not-applicable", "no_key_material")
    if asset_type in _TLS_TYPES:
        if facts.get("tls") is False or facts.get("plaintext_only"):
            return "not-applicable", "no_tls_in_use"
        if "tls" in facts and facts.get("tls") is None:
            return "unknown", "no_tls_handshake"
        return "unknown", "kex_not_read"
    if asset_type in _KEX_ELSEWHERE_TYPES:
        return "not-applicable", "kex_judged_elsewhere"
    if asset_type in _SSH_TYPES:
        return "unknown", "kex_not_read"
    if asset_type == "ike_endpoint":
        unread = facts.get("mode") == "fragile" or "packet budget used up" in (facts.get("unknown") or [])
        return ("unknown", "kex_not_read") if unread else ("not-applicable", "kex_judged_elsewhere")
    return "not-applicable", "no_public_key"


_ROW = object()


def _get(row: Any, name: str) -> Any:
    return row.get(name) if isinstance(row, dict) else getattr(row, name, None)


def classify_pqc(row: Any, codes: list[str] | None = None, *, quantum_vulnerable: Any = _ROW,
                 elsewhere: Callable[[Any], int | None] | None = None) -> tuple[str, str]:
    """The PQC class of one stored asset and why: ``(class, basis)``, ``basis`` a key of ``CLASS_BASIS``.

    The one class function: the run posture, the asset detail, the run asset list, drift, the heat map, the export
    (``zs:pqc_class``) and the quantum risk grade all call it. ``row``: a stored asset (or a dict with ``asset_type``,
    ``quantum_vulnerable``, ``facts``, ``algorithm``); ``codes``: the finding codes as the view shows them;
    ``quantum_vulnerable``: a re-judged verdict (drift) instead of the stored one; ``elsewhere``: for a run-wide
    view, the id of a row of the same run that another job read with a verdict (``JudgedElsewhere``): such an
    ``unknown`` row is ``not-applicable`` / ``read_elsewhere`` (EC-3)."""
    asset_type = str(_get(row, "asset_type") or "")
    qv = _get(row, "quantum_vulnerable") if quantum_vulnerable is _ROW else quantum_vulnerable
    facts = _get(row, "facts")
    facts = facts if isinstance(facts, dict) else {}
    algorithm = _get(row, "algorithm")
    codes = codes or []
    if "DISK_XTS_128" in codes:
        return "grover-weakened", "grover_128_bit"
    if asset_type == "disk_encryption" and qv is False and \
            "128" in str(facts.get("method") or facts.get("cipher") or ""):
        return "grover-weakened", "grover_128_bit"  # any 128-bit volume key (BitLocker Aes128, aes-cbc-128), not only XTS
    if qv is not None:  # a symmetric cipher, MAC or hash is never quantum-vulnerable, whatever its collector said
        sym = symmetric_key(asset_type, algorithm, facts, _get(row, "key_size"))
        if sym is not None:
            kind, bits = sym
            # an unrecorded size reads as 128 bits only to overrule a quantum-vulnerable verdict; a stored "safe"
            # verdict is never downgraded without the size (a LUKS volume's aes-xts-plain64 records none)
            if kind == "cipher" and ((bits is not None and bits <= 128) or (bits is None and qv is True)):
                return "grover-weakened", "grover_128_bit"
            if qv is True:
                return "quantum-safe", "symmetric_not_shor"
    if qv is True:
        return "quantum-vulnerable", "shor_breaks"
    if qv is False:
        return _safe_class(asset_type, algorithm, facts)
    cls, basis = _unread_class(asset_type, algorithm, facts)
    if cls == "unknown" and elsewhere is not None and elsewhere(row) is not None:
        return "not-applicable", "read_elsewhere"
    return cls, basis


# Symmetric cryptography (review 6038529822 M5): Shor breaks public-key algorithms only. Ciphers, MACs, hashes and
# KDFs keep their security against a quantum computer up to Grover's quadratic search: a cipher key of 128 bits or less
# is "weakened" (NIST's PQC security category 1 is defined relative to AES-128; NIST IR 8547 keeps AES-128 acceptable,
# CNSA 2.0 requires AES-256), 192 bits or more, a MAC, a hash or a KDF is quantum-safe. What SP 800-131A disallows
# (DES, Triple DES, RC4, MD5 ...) is "deprecated" whatever its quantum class (``qgrade.graded_pqc_class``).
#
# Detection is by primitive class (review 6057476173 m2), not by a list of names: algid's primitive first (the one
# identity table), then each symmetric class's families; a public-key family (algid), a hash-and-sign name
# ("SHA256withRSA") or a JOSE public-key algorithm (RS256, ES384, PS512, EdDSA) is never symmetric.
_SYMMETRIC_PRIMITIVES = {"block-cipher": "cipher", "stream-cipher": "cipher", "ae": "cipher", "mac": "mac",
                         "hash": "hash", "xof": "hash", "kdf": "kdf"}
_SYMMETRIC_CLASSES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # block, stream and authenticated ciphers
    ("cipher", re.compile(r"^(aes|rijndael|3des|tdea|des|triple|rc[2456]|arcfour|blowfish|twofish|threefish|serpent|"
                          r"x?chacha|salsa20|camellia|aria|seed|idea|sm4|cast|gost.?28147|magma|kuznyechik|kalyna|"
                          r"skipjack|ascon)", re.IGNORECASE)),
    # MACs: HMAC, CMAC, GMAC, KMAC, Poly1305, SipHash, and JOSE's HMAC algorithms (HS256 / HS384 / HS512)
    ("mac", re.compile(r"^(hmac|cmac|gmac|kmac|poly1305|siphash|hs(256|384|512)$)", re.IGNORECASE)),
    # hashes and XOFs
    ("hash", re.compile(r"^(sha|md[245]|ripemd|blake|whirlpool|sm3|keccak|shake|streebog|tiger)", re.IGNORECASE)),
    # key derivation and password hashing
    ("kdf", re.compile(r"^(pbkdf|hkdf|scrypt|argon2|bcrypt|kbkdf|concat-?kdf|x9\.?63-?kdf|kdf)", re.IGNORECASE)),
)
_WITH_PUBLIC_KEY = re.compile(r"with", re.IGNORECASE)  # a hash-and-sign name ("SHA256withRSA", "SM3withSM2")
_JOSE_PUBLIC_KEY = re.compile(r"^(rs|ps|es)(256|384|512)k?$|^eddsa$|^ed(25519|448)$", re.IGNORECASE)
_TRIPLE_DES = re.compile(r"^(3des|tdea|desede|triple|des-?ede|des3|des-?cbc3)", re.IGNORECASE)  # DES-CBC3: 3DES
# an OpenSSL cipher-suite name ("AES128-SHA", "DES-CBC3-SHA", "RC4-MD5", "AES256-GCM-SHA384"): a cipher, then the
# suite's MAC; with no key-exchange part it is static RSA key exchange, which Shor breaks (review 6060527885 m2)
_OPENSSL_SUITE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*-(sha|sha1|sha256|sha384|md5)$", re.IGNORECASE)
_SINGLE_DES = re.compile(r"^des(?!-?ede)(?![a-z0-9])", re.IGNORECASE)
# a key or digest size in a name ("AES-128-GCM", "AES256", "HMAC-SHA256"), never a mode's counter ("aes-xts-plain64")
_KEY_BITS = re.compile(r"(?<!\d)(112|128|168|192|224|256|384|512)(?!\d)")
_NOT_SYMMETRIC_TYPES = _CERT_TYPES | _PRIVATE_KEY_TYPES | _TLS_TYPES | _SSH_TYPES | _KEX_ELSEWHERE_TYPES | {
    "ike_endpoint", "appliance_config"}


def _int_bits(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 < value <= 1024:
        return value
    if isinstance(value, str) and value.strip().isdigit() and 0 < int(value.strip()) <= 1024:
        return int(value.strip())
    return None


def symmetric_class(text: str) -> str | None:
    """The symmetric primitive class of one algorithm name (``cipher`` / ``mac`` / ``hash`` / ``kdf``), None for a
    public-key or unknown name."""
    text = text.strip()
    if not text or _WITH_PUBLIC_KEY.search(text) or _JOSE_PUBLIC_KEY.match(text) or algid.family_label(text):
        return None
    found = algid.resolve(text)
    primitive = str(getattr(found, "primitive", "") or "") if found is not None else ""
    if primitive:
        return _SYMMETRIC_PRIMITIVES.get(primitive)  # algid names the primitive: a public-key one is None
    return next((kind for kind, pattern in _SYMMETRIC_CLASSES if pattern.match(text)), None)


def symmetric_key(asset_type: str, algorithm: Any, facts: Mapping[str, Any] | None,
                  key_size: Any = None) -> tuple[str, int | None] | None:
    """``(class, key bits or None)`` when the asset's cryptography is symmetric (``symmetric_class``: a cipher, a MAC,
    a hash or a KDF), else None. KMS ``SYMMETRIC_DEFAULT`` is AES-256-GCM. A certificate, private key, endpoint or
    IKE / SSH setting is never read as symmetric (its public-key part decides). ``key_size``: the stored column."""
    facts = facts if isinstance(facts, Mapping) else {}
    if asset_type in _NOT_SYMMETRIC_TYPES:
        return None
    spec = facts.get("key_spec")
    if asset_type == "kms_key" and isinstance(spec, str) and spec:
        if spec.upper() == "SYMMETRIC_DEFAULT":
            return "cipher", 256
        if spec.upper().startswith("HMAC"):
            return "mac", _int_bits((_KEY_BITS.findall(spec) or [None])[-1])
        return None  # an asymmetric key spec (RSA_2048, ECC_NIST_P256 ...)
    for raw in (algorithm, facts.get("algorithm"), facts.get("key_alg"), facts.get("cipher"), facts.get("method")):
        text = raw.strip() if isinstance(raw, str) else ""
        if not text:
            continue
        if _WITH_PUBLIC_KEY.search(text) or _JOSE_PUBLIC_KEY.match(text) or algid.family_label(text):
            return None  # a public-key family (RSA, EC, DSA ...), a signature scheme or a JOSE public-key algorithm
        kind = symmetric_class(text)
        if kind is None:
            continue
        if kind == "cipher" and _OPENSSL_SUITE.match(text) and "hmac" not in text.lower():
            return None  # a TLS cipher suite: its key exchange decides, not its bulk cipher
        if kind == "cipher" and _TRIPLE_DES.match(text):
            return kind, 112  # three 56-bit keys: 112 bits of strength
        if kind == "cipher" and _SINGLE_DES.match(text):
            return kind, 56
        if kind == "cipher" and text.lower().startswith(("chacha", "xchacha", "salsa20")):
            return kind, 256  # one key size
        found = algid.resolve(text)
        bits = (getattr(found, "key_size", None) if found is not None else None) or _int_bits(key_size) \
            or _int_bits(facts.get("key_size")) or _int_bits(facts.get("key_length")) \
            or _int_bits(facts.get("key_bits")) or _int_bits((_KEY_BITS.findall(text) or [None])[0])
        return kind, bits
    return None


def stored_verdict(row: Any, *, quantum_vulnerable: Any = _ROW) -> bool | None:
    """The quantum verdict as every count reads it, the stored one corrected by the class rule (``graded_class``):

    * a symmetric cipher, MAC, hash or KDF (``symmetric_key``) is never quantum-vulnerable, whatever its collector
      said (review 6038529822 M5): False;
    * unless SP 800-131A disallows it today (DES, Triple DES, RC4, MD5 ...): None, because its class is
      ``deprecated``, which is outside readiness like every other disallowed asset (review 6057476173 B1);
    * anything else as stored.

    ``quantum_vulnerable`` stands in for the stored verdict when a caller re-judged the row (drift's ``reclassify``).
    The run posture, the team view (``collections_view.node_row``), the run list, the asset list, the waves, drift and
    the CycloneDX export all read this one function."""
    qv = _get(row, "quantum_vulnerable") if quantum_vulnerable is _ROW else quantum_vulnerable
    if qv is None:
        return None
    facts = _get(row, "facts")
    facts = facts if isinstance(facts, Mapping) else {}
    if symmetric_key(str(_get(row, "asset_type") or ""), _get(row, "algorithm"), facts,
                     _get(row, "key_size")) is None:
        return qv
    from types import SimpleNamespace

    from backend.utilities.cbom_sources import qgrade as QG

    return None if QG.disallowed_now(SimpleNamespace(**row) if isinstance(row, dict) else row) else False


def verdict_corrections(session: Session, *conditions: Any) -> dict[int, tuple[int | None, bool | None, bool | None]]:
    """The stored rows (``CbomCollectedAsset`` matching ``conditions``) whose ``stored_verdict`` differs from the
    stored column: ``{id: (run_id, stored, corrected)}``. A grouped SQL count over ``quantum_vulnerable`` (the run
    list's column, the asset list's chip and filter) applies these to count what every other surface counts (review
    6057476173 M1). Only rows that can be symmetric (not a certificate, key, endpoint or setting with a public-key
    part) and carry a verdict are read, so a run of certificates and endpoints reads nothing."""
    from types import SimpleNamespace

    cols = (CbomCollectedAsset.id, CbomCollectedAsset.run_id, CbomCollectedAsset.asset_type,
            CbomCollectedAsset.algorithm, CbomCollectedAsset.key_size, CbomCollectedAsset.facts,
            CbomCollectedAsset.quantum_vulnerable)
    query = select(*cols).where(*conditions, CbomCollectedAsset.quantum_vulnerable.is_not(None),  # type: ignore[union-attr]
                                CbomCollectedAsset.asset_type.notin_(sorted(_NOT_SYMMETRIC_TYPES | {"coverage"})))  # type: ignore[union-attr]
    out: dict[int, tuple[int | None, bool | None, bool | None]] = {}
    for aid, run_id, a_type, algorithm, key_size, facts, qv in session.exec(query).all():
        corrected = stored_verdict(SimpleNamespace(asset_type=a_type, algorithm=algorithm, key_size=key_size,
                                                   facts=facts if isinstance(facts, dict) else {},
                                                   quantum_vulnerable=qv))
        if corrected is not qv:
            out[int(aid)] = (run_id, qv, corrected)
    return out


_CORRECTIONS: OrderedDict[tuple, dict[int, tuple[int | None, bool | None, bool | None]]] = OrderedDict()
_CORRECTIONS_MAX = 32
_CORRECTIONS_LOCK = threading.Lock()


def scope_corrections(session: Session, team_id: int, *, run_id: int | None = None,
                      job_id: int | None = None) -> dict[int, tuple[int | None, bool | None, bool | None]]:
    """``verdict_corrections`` of one team / run / job scope, kept in a small per-process cache (review 6060527885
    m1: the asset list does not re-classify every symmetric row on each request). Stored assets are written once and
    never changed, so the key is the scope, its candidate rows' count, highest id, newest write time and job-id sum,
    and the grade model (which hashes this module, so a rule change is a new key). The write time and the job sum make
    a reused id (SQLite without AUTOINCREMENT gives a deleted highest id to the next row) a new key (review
    6061787002)."""
    from backend.utilities.cbom_sources import qgrade as QG

    conditions = [CbomCollectedAsset.team_id == team_id]
    if run_id is not None:
        conditions.append(CbomCollectedAsset.run_id == run_id)
    if job_id is not None:
        conditions.append(CbomCollectedAsset.job_id == job_id)
    count, top, newest, jobs = session.exec(select(
            func.count(), func.max(CbomCollectedAsset.id), func.max(CbomCollectedAsset.created_at),
            func.sum(CbomCollectedAsset.job_id)).where(
        *conditions, CbomCollectedAsset.quantum_vulnerable.is_not(None),  # type: ignore[union-attr]
        CbomCollectedAsset.asset_type.notin_(sorted(_NOT_SYMMETRIC_TYPES | {"coverage"})))).one()  # type: ignore[union-attr]
    key = (team_id, run_id, job_id, int(count or 0), int(top or 0), str(newest), int(jobs or 0),
           QG.GRADE_MODEL_VERSION)
    with _CORRECTIONS_LOCK:
        hit = _CORRECTIONS.get(key)
        if hit is not None:
            _CORRECTIONS.move_to_end(key)
            return hit
    found = verdict_corrections(session, *conditions) if count else {}
    with _CORRECTIONS_LOCK:
        _CORRECTIONS[key] = found
        while len(_CORRECTIONS) > _CORRECTIONS_MAX:
            _CORRECTIONS.popitem(last=False)
    return found


def sibling_key(row: Any) -> tuple[str, str, str]:
    """What "the same object" means for the read-elsewhere rule: asset type, target and location as stored."""
    return (str(_get(row, "asset_type") or ""), str(_get(row, "target") or ""), str(_get(row, "location") or ""))


class JudgedElsewhere:
    """For one run: the id of a row with a quantum verdict that another job read for the same (asset type, target,
    location), or None (EC-3: one key file read by Tier-1 SSH without permission and by the host agent as root is
    one quantum-vulnerable key, not one vulnerable and one unknown).

    Built from the run's rows when the caller has them all (posture, export summary), else it asks the database once
    per key, only for rows whose class would be ``unknown`` (list pages, asset detail)."""

    def __init__(self, rows: Iterable[Any] | None = None, *, session: Session | None = None,
                 team_id: int | None = None, run_id: int | None = None) -> None:
        self._known: dict[tuple[str, str, str], list[tuple[int | None, int]]] | None = None
        self._session, self._team_id, self._run_id = session, team_id, run_id
        self._cache: dict[tuple[str, str, str], list[tuple[int | None, int]]] = {}
        if rows is not None:
            known: dict[tuple[str, str, str], list[tuple[int | None, int]]] = defaultdict(list)
            for r in rows:
                if _get(r, "quantum_vulnerable") is not None and _get(r, "asset_type") != "coverage":
                    known[sibling_key(r)].append((_get(r, "job_id"), _get(r, "id")))
            self._known = dict(known)

    def _judged(self, key: tuple[str, str, str]) -> list[tuple[int | None, int]]:
        if self._known is not None:
            return self._known.get(key, [])
        if self._session is None or self._run_id is None:
            return []
        if key not in self._cache:
            a_type, target, location = key
            query = select(CbomCollectedAsset.job_id, CbomCollectedAsset.id).where(
                CbomCollectedAsset.team_id == self._team_id, CbomCollectedAsset.run_id == self._run_id,
                CbomCollectedAsset.asset_type == a_type, CbomCollectedAsset.location == location,
                CbomCollectedAsset.quantum_vulnerable.is_not(None))  # type: ignore[union-attr]
            query = query.where(CbomCollectedAsset.target == target) if target else query.where(
                or_(CbomCollectedAsset.target.is_(None), CbomCollectedAsset.target == ""))  # type: ignore[union-attr]
            self._cache[key] = [(j, i) for j, i in self._session.exec(query.order_by(CbomCollectedAsset.id)).all()]
        return self._cache[key]

    def prefetch(self, rows: Iterable[Any], *, batch: int = 500) -> int:
        """Read the verdict rows of many keys at once (set-based: one statement per ``batch`` locations), so grading
        N rows asks the database a constant number of times instead of once per row (q109 follow-up: the first store
        write after the identity migration re-graded 10,000 unread certificates with one query each, ~7 ms apiece).
        Only rows that can reach the rule (no stored verdict) are looked up; the answers are exactly ``_judged``'s:
        same team, run, asset type, target (None and "" alike) and location, a verdict, in id order. Returns the keys
        read."""
        if self._known is not None or self._session is None or self._run_id is None:
            return 0
        wanted = {sibling_key(r) for r in rows
                  if _get(r, "quantum_vulnerable") is None and _get(r, "asset_type") != "coverage"}
        wanted -= set(self._cache)
        if not wanted:
            return 0
        found: dict[tuple[str, str, str], list[tuple[int | None, int]]] = {k: [] for k in wanted}
        locations = sorted({loc for _t, _g, loc in wanted})
        for start in range(0, len(locations), batch):
            query = select(CbomCollectedAsset.job_id, CbomCollectedAsset.id, CbomCollectedAsset.asset_type,
                           CbomCollectedAsset.target, CbomCollectedAsset.location).where(
                CbomCollectedAsset.team_id == self._team_id, CbomCollectedAsset.run_id == self._run_id,
                CbomCollectedAsset.location.in_(locations[start:start + batch]),  # type: ignore[attr-defined]
                CbomCollectedAsset.quantum_vulnerable.is_not(None))  # type: ignore[union-attr]
            for job_id, row_id, a_type, target, location in self._session.exec(query).all():
                key = (str(a_type or ""), str(target or ""), str(location or ""))
                if key in found:
                    found[key].append((job_id, row_id))
        for key, hits in found.items():
            self._cache[key] = sorted(hits, key=lambda h: h[1])
        return len(found)

    def __call__(self, row: Any) -> int | None:
        job_id = _get(row, "job_id")
        for other_job, other_id in self._judged(sibling_key(row)):
            if other_job != job_id:
                return other_id
        return None


def readiness(classes: Mapping[str, int]) -> tuple[float | None, dict[str, Any]]:
    """PQC readiness and what it rests on. The percentage is ``cbom_metrics.quantum_readiness_pct`` over the judged
    classes; it is withheld (None, ``status: "not_enough_identified"``) when more assets are ``unknown`` than judged,
    so 999 unidentified assets and one AES key never read "100 %" (EC-4)."""
    judged = sum(int(classes.get(c, 0) or 0) for c in JUDGED_CLASSES)
    vulnerable = int(classes.get("quantum-vulnerable", 0) or 0)
    unknown = int(classes.get("unknown", 0) or 0)
    deprecated = int(classes.get("deprecated", 0) or 0)  # no public key, SP 800-131A disallowed: outside readiness
    basis = {"judged": judged, "ready": judged - vulnerable, "unknown": unknown,
             "not_applicable": int(classes.get("not-applicable", 0) or 0) + deprecated, "deprecated": deprecated,
             "status": "ok"}
    if unknown > judged:
        basis["status"] = "not_enough_identified"
        return None, basis
    pct = quantum_readiness_pct(vulnerable, judged)
    if pct is None:
        basis["status"] = "nothing_judged"
    return pct, basis


# readiness_actions: how many groups the readiness card names (the full list is ``readiness_actions_all``)
READINESS_ACTIONS_TOP = 3


def quantum_code(codes: Iterable[str]) -> str | None:
    """The finding code that makes an asset quantum-vulnerable (KB ``pqc: quantum-broken``), as the run results'
    migration rows pick it (``migration_code``); None when the asset carries no such code."""
    return next((c for c in codes if (crypto_kb.entry("node", c) or {}).get("pqc") == "quantum-broken"), None)


def readiness_actions(groups: Mapping[tuple[str, str | None], int],
                      classes: Mapping[str, int]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """What would raise PQC readiness (issue #271): the quantum-vulnerable assets per (asset type, quantum finding
    code), largest group first, each with the KB title and fix and ``readiness_after``, the readiness this run would
    have if that group alone were moved to hybrid or post-quantum cryptography (``readiness`` itself, so the page never
    computes a readiness). Returns (the top ``READINESS_ACTIONS_TOP``, every group)."""
    vulnerable = int(classes.get("quantum-vulnerable", 0) or 0)
    out = []
    for (a_type, code), n in sorted(groups.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1] or "")):
        entry = (crypto_kb.entry("node", code) or {}) if code else {}
        fixed = {**classes, "quantum-vulnerable": max(0, vulnerable - n),
                 "quantum-safe": int(classes.get("quantum-safe", 0) or 0) + min(n, vulnerable)}
        out.append({"asset_type": a_type, "type_label": type_label(a_type), "type_label_plural": type_label_plural(a_type),
                    "code": code, "assets": n,
                    "title": entry.get("title") or CLASS_BASIS["shor_breaks"][1],
                    "fix": crypto_kb.summary_fix("node", [code]) if code else None,
                    "readiness_after": readiness(fixed)[0]})
    return out[:READINESS_ACTIONS_TOP], out


def type_label(asset_type: str | None) -> str:
    """The run table's type name (``run_assets.type_label``), imported late to keep this module import-cycle free."""
    from backend.utilities.cbom_sources.run_assets import type_label as label

    return label(asset_type)


def type_label_plural(asset_type: str | None) -> str:
    """``type_label`` counted ("CA templates"), imported late like ``type_label``."""
    from backend.utilities.cbom_sources.run_assets import type_label_plural as label

    return label(asset_type)


def readiness_excluded(bases: Mapping[str, int]) -> list[dict[str, Any]]:
    """The assets outside the readiness denominator (classes unknown and not-applicable), per reason, most first."""
    rows = [{"class": CLASS_BASIS[b][0], "basis": b, "assets": n, "text": CLASS_BASIS[b][1]}
            for b, n in bases.items() if b in CLASS_BASIS and CLASS_BASIS[b][0] not in JUDGED_CLASSES and n]
    return sorted(rows, key=lambda r: (-r["assets"], r["basis"]))


def readiness_pct(vulnerable: int, judged: int, unknown: int) -> float | None:
    """``readiness`` for callers that count views, not classes (drift)."""
    return readiness({"quantum-vulnerable": vulnerable, "quantum-safe": max(0, judged - vulnerable),
                      "unknown": unknown})[0]


def run_class_summary(session: Session, *, team_id: int, run_id: int) -> dict[str, Any]:
    """Whole-run class counts and readiness from ``classify_pqc`` (with the read-elsewhere rule), over every stored
    asset of the run whatever its size: the export's metadata reads it, so an export cut at its cap still says how
    many assets of each class the run holds (EC-8). Stored finding codes stand in for today's view: the one code the
    class reads (``DISK_XTS_128``) is never date-based."""
    cols = (CbomCollectedAsset.id, CbomCollectedAsset.job_id, CbomCollectedAsset.asset_type,
            CbomCollectedAsset.target, CbomCollectedAsset.location, CbomCollectedAsset.algorithm,
            CbomCollectedAsset.quantum_vulnerable, CbomCollectedAsset.facts, CbomCollectedAsset.finding_codes,
            CbomCollectedAsset.key_size)
    from backend.utilities.cbom_sources import resource_identity as RI

    query = select(*cols).where(CbomCollectedAsset.team_id == team_id, CbomCollectedAsset.run_id == run_id,
                                RI.run_counted(session, team_id, run_id),  # as run_posture (Q3-01, QA3 Q1-01)
                                CbomCollectedAsset.asset_type != "coverage").order_by(CbomCollectedAsset.id)
    names = ("id", "job_id", "asset_type", "target", "location", "algorithm", "quantum_vulnerable", "facts",
             "finding_codes", "key_size")
    rows = [dict(zip(names, r)) for r in session.exec(query).all()]
    elsewhere = JudgedElsewhere(rows)
    classes: Counter[str] = Counter(graded_class(r, list(r["finding_codes"] or []), elsewhere=elsewhere)[0]
                                    for r in rows)
    pct, basis = readiness(classes)
    return {"assets": len(rows), "pqc_classes": {c: classes.get(c, 0) for c in PQC_CLASSES},
            "pqc_readiness_pct": pct, "readiness_basis": basis, "pqc_class_model": PQC_CLASS_MODEL}


def graded_class(row: Any, codes: list[str], *, elsewhere: Any = None) -> tuple[str, str]:
    """(class, basis) as every surface shows it and as the quantum risk grade reads it: ``classify_pqc``, except that
    an asset SP 800-131A disallows with no public-key class (not applicable, or symmetric) is ``deprecated``
    (``qgrade.graded_pqc_class``, the one rule the grade reads too)."""
    from types import SimpleNamespace

    from backend.utilities.cbom_sources import qgrade as QG

    cls, basis = classify_pqc(row, codes, elsewhere=elsewhere)
    if cls not in ("not-applicable", "grover-weakened", "quantum-safe"):
        return cls, basis
    probe = SimpleNamespace(**row) if isinstance(row, dict) else row
    graded = QG.graded_pqc_class(cls, probe)
    return (graded, "sp800_131a_disallowed") if graded != cls else (cls, basis)


def hndl(asset_type: str, quantum_vulnerable: bool | None) -> bool:
    return asset_type in IN_TRANSIT and quantum_vulnerable is True


def mosca(risk_model: dict[str, Any] | None) -> dict[str, Any]:
    model = risk_model or {}
    x, y, z = (model.get(k) for k in ("data_shelf_life_years", "migration_years", "threat_years"))
    if not all(isinstance(v, (int, float)) for v in (x, y, z)):
        return {"configured": False, "x": x, "y": y, "z": z,
                "note": "Set how long your data must stay secret (X), how long migration takes (Y) and when you "
                        "expect a cryptographically relevant quantum computer (Z) in Settings."}
    gap = (x or 0) + (y or 0) - (z or 0)
    return {"configured": True, "x": x, "y": y, "z": z, "at_risk": gap > 0, "years_over": gap,
            "verdict": (f"At risk: X + Y = {x + y} years exceeds Z = {z}; data encrypted today with quantum-vulnerable "
                        f"key exchange can be decrypted while it still needs to be secret.") if gap > 0 else
                       (f"Inside the window: X + Y = {x + y} years does not exceed Z = {z}, with {-gap} year(s) "
                        "to spare.")}


def _ip_of(value: str | None) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    host, _port = _host_port(value or "")
    if not host:
        return None
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None  # a host name: no DNS lookups here, so its exposure stays unknown


def asset_exposure(facts: dict[str, Any] | None, target: str | None, location: str | None, *,
                   override: str | None = None, node_segment: str | None = None) -> tuple[str, str]:
    """(exposure, basis): ``internet`` | ``internal`` | ``unknown`` and why; the first rule that applies wins:

    1. the source's exposure set by the team (``override``);
    2. the collector's own ``internet_facing`` fact (cloud collectors: load balancer scheme, public database, public IP,
       CloudFront, API Gateway, EKS endpoint ...);
    3. the scan node sits in a segment named DMZ;
    4. the target is an IP address: public (``ipaddress.is_global``) is internet, private / loopback / link-local is
       internal. Host names stay unknown (no DNS lookups).
    """
    if override in EXPOSURES:
        return override, "set on the source"
    facts = facts if isinstance(facts, dict) else {}
    flag = facts.get("internet_facing")
    if isinstance(flag, bool):
        reason = str(facts.get("internet_facing_reason") or "").strip()[:120]
        return ("internet" if flag else "internal"), ("reported by the collector" + (f": {reason}" if reason else ""))
    if str(node_segment or "").strip().lower() == "dmz":
        return "internet", "scan node segment DMZ"
    for value in (target, location):
        ip = _ip_of(value)
        if ip is None:
            continue
        if ip.is_global:
            return "internet", f"public IP address {ip}"
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return "internal", f"private IP address {ip}"
    return "unknown", "no exposure fact"


def job_metadata(params: dict[str, Any] | None, source: CbomCollectionSource | None,
                 node: CbomScanNode | None) -> dict[str, Any]:
    """Business criticality, exposure override, node segment and data lifetime (Mosca X of the source) for one job:
    the values snapshotted in the job when the run was created, else (jobs created before the snapshot) the source's
    and node's current values."""
    snap = (params or {}).get("metadata")
    if isinstance(snap, dict):
        return {"criticality": snap.get("business_criticality"), "exposure": snap.get("exposure"),
                "segment": snap.get("node_segment"), "data_lifetime_years": snap.get("data_lifetime_years")}
    cfg = (source.config or {}) if source else {}
    return {"criticality": cfg.get("business_criticality"), "exposure": cfg.get("exposure"),
            "segment": node.segment if node else None, "data_lifetime_years": cfg.get("data_lifetime_years")}


def _job_context(session: Session, team_id: int, run_id: int, sources: dict[int, CbomCollectionSource]
                 ) -> dict[int, dict[str, Any]]:
    jobs = session.exec(select(CbomCollectionJob).where(CbomCollectionJob.team_id == team_id,
                                                        CbomCollectionJob.run_id == run_id)).all()
    nodes = {n.id: n for n in session.exec(select(CbomScanNode).where(CbomScanNode.team_id == team_id)).all()}
    # source_name: the source's name, else (a deleted source) the job's snapshot name, as the run's /assets list
    return {job.id: {**job_metadata(job.params, sources.get(job.source_id or 0), nodes.get(job.node_id or 0)),
                     "source_name": _job_source_name(job, sources.get(job.source_id or 0))}
            for job in jobs if job.id is not None}


def _job_source_name(job: CbomCollectionJob | None, source: CbomCollectionSource | None) -> str | None:
    """The name a run shows for a job's source: the live name, else the name snapshotted on the job (a deleted
    source keeps it there, ``removal.remove_source``), else None; the rule of ``inventory.public_asset``."""
    return (source.name if source is not None else None) or \
        ((job.params or {}).get("source_name") if job is not None else None) or None


CLAUSE_VERDICTS = ("fail", "needs_evidence")


def clause_verdict(assets: int, unrecorded: int) -> str:
    """A knowledge-base clause the run's findings touch: ``fail`` when at least one asset is behind it on a recorded
    algorithm (or a code that always cites it); ``needs_evidence`` when every asset behind it was cited for review
    only, because the algorithm the clause depends on was not recorded (#289): neither a violation nor a pass."""
    return "needs_evidence" if assets > 0 and unrecorded >= assets else "fail"


def framework_verdict(clauses: list[dict[str, Any]]) -> str | None:
    """A framework's verdict from its knowledge-base clauses: ``fail`` when any clause fails, ``needs_evidence`` when
    every touched clause needs evidence, None when no clause is touched."""
    verdicts = {c.get("verdict") for c in clauses}
    return "fail" if "fail" in verdicts else ("needs_evidence" if verdicts else None)


def _repeated_certificates(rows: Iterable[Any]) -> set[int]:
    """Ids of the certificate rows of one run that repeat a certificate another row already holds (the same
    ``asset_keys.correlate`` key): counted once in the posture's classes and readiness."""
    from backend.utilities.cbom_sources import asset_keys as AK

    certs = [r for r in rows if r.asset_type != "coverage"
             and (r.asset_type in AK.CERT_TYPES or getattr(r, "cdx_type", "") == "certificate")]
    if len(certs) < 2:
        return set()
    seen: set[str] = set()
    out: set[int] = set()
    for row, key in sorted(zip(certs, AK.correlate([AK.observation(r) for r in certs])), key=lambda p: p[0].id or 0):
        if not isinstance(key, str):
            continue
        if key in seen:
            out.add(int(row.id))
        seen.add(key)
    return out


def deleted_sources(session: Session, team_id: int, run_id: int, fold: Any, history: Any) -> list[dict[str, Any]]:
    """``[{"name", "assets"}]``: the run's rows only a since-deleted source read (``resource_identity.history_jobs``),
    per source, coverage rows aside. The run's pages show them with a "deleted source" badge; no figure counts them."""
    from backend.utilities.cbom_sources import resource_identity as RI

    if not history:
        return []
    counts = dict(session.exec(select(CbomCollectedAsset.job_id, func.count()).where(
        CbomCollectedAsset.team_id == team_id, CbomCollectedAsset.run_id == run_id, RI.kept_clause(fold),
        CbomCollectedAsset.job_id.in_(list(history)),  # type: ignore[union-attr]
        CbomCollectedAsset.asset_type != "coverage").group_by(CbomCollectedAsset.job_id)).all())
    out: dict[str, int] = {}
    for job in session.exec(select(CbomCollectionJob).where(CbomCollectionJob.id.in_(list(history)))).all():  # type: ignore[union-attr]
        name = _job_source_name(job, None) or "Deleted source"
        out[name] = out.get(name, 0) + int(counts.get(job.id, 0) or 0)
    return [{"name": n, "assets": c} for n, c in sorted(out.items(), key=lambda kv: kv[0].casefold())]


def run_posture(session: Session, *, team_id: int, run_id: int, risk_model: dict[str, Any] | None,
                top: int = 10) -> dict[str, Any]:
    from backend.utilities.cbom_sources import resource_identity as RI
    from backend.utilities.cbom_sources.classify import shown
    from backend.utilities.cbom_sources.qgrade import RunGrades

    # a resource two jobs of the run read is one asset (staging QA Q3-01): the run list's rows, counted once
    fold = RI.run_fold(session, team_id, run_id)
    # pre-staging QA 3 Q1-01: a deleted source's rows are the run's history, never its figures (RI.history_jobs)
    history = RI.history_jobs(session, team_id, [run_id])[int(run_id)]
    rows = session.exec(select(CbomCollectedAsset)
                        .where(CbomCollectedAsset.team_id == team_id, CbomCollectedAsset.run_id == run_id,
                               RI.counted_clause(fold, history))).all()
    now = _dt.datetime.utcnow()
    sources = {s.id: s for s in session.exec(select(CbomCollectionSource).where(
        CbomCollectionSource.team_id == team_id)).all()}
    job_ctx = _job_context(session, team_id, run_id, sources)
    agility = AGILITY.RunAgility(session, team_id, run_id, sources)  # CB-24: fix class per asset, at view time
    grades = RunGrades(session, team_id=team_id, run_id=run_id, risk_model=risk_model)  # quantum risk grade (CB-19)
    elsewhere = JudgedElsewhere(rows)  # CB-18 EC-3: an object another job of this run read is not "unknown"
    team = REG_ENTITY.profile_of(risk_model)  # the clauses that bind the team (SOW audit A-11), as every surface cites
    bases: Counter[str] = Counter()
    exposure_counts: Counter[str] = Counter()
    classes: Counter[str] = Counter()
    impacts: Counter[str] = Counter()
    codes: Counter[str] = Counter()
    vulnerable_groups: Counter[tuple[str, str | None]] = Counter()  # readiness_actions (issue #271)
    hndl_count = 0
    risky: list[dict[str, Any]] = []
    clause_assets: dict[tuple[str, str], set[int]] = defaultdict(set)
    clause_meta: dict[tuple[str, str], dict[str, Any]] = {}
    clause_recorded: dict[tuple[str, str], set[int]] = defaultdict(set)  # cited on a recorded algorithm (or always)
    # one certificate read at several places of the run (a SQL Server certificate in master and msdb) is ONE asset in
    # the class counts and the readiness, as the team view counts it (``asset_keys.correlate``, review 6038529822 M1);
    # ``asset_rows`` keeps the row count
    repeated = _repeated_certificates(rows)
    row_count = 0
    for row in rows:
        aid, a_type, qv, facts, source_id = row.id, row.asset_type, stored_verdict(row), row.facts, row.source_id
        location, name, job_id, target = row.location, row.name, row.job_id, row.target
        view = shown(row, now)  # date-based findings (certificate expiry, library end of life) judged today
        impact, a_codes, finding = view["impact"], view["finding_codes"], view["finding"]
        a_codes = [c for c in a_codes if not c.startswith("COVERAGE_")]
        if a_type == "coverage":
            grades.add(row, a_codes)
            continue
        cls, basis = graded_class(row, a_codes, elsewhere=elsewhere)
        row_count += 1
        if aid not in repeated:
            classes[cls] += 1
            bases[basis] += 1
            if cls == "quantum-vulnerable":
                vulnerable_groups[(a_type, quantum_code(a_codes))] += 1
        agility.add(row, a_codes)
        if impact:
            impacts[impact] += 1
        codes.update(a_codes)
        if hndl(a_type, qv):
            hndl_count += 1
        source = sources.get(source_id or 0)
        ctx = job_ctx.get(job_id or 0) or {}
        crit = str(ctx.get("criticality") or "medium").lower()
        exposure, basis_exposure = asset_exposure(facts, target, location, override=ctx.get("exposure"),
                                                  node_segment=ctx.get("segment"))
        # the quantum risk grade reuses the score's exposure (CB-19) and this loop's class (one class per row)
        grades.add(row, a_codes, (exposure, basis_exposure), cls=cls)
        exposure_counts[exposure] += 1
        if impact:
            risky.append({"id": aid, "type": a_type, "name": name or location, "location": location, "impact": impact,
                          "criticality": crit, "exposure": exposure, "exposure_basis": basis_exposure,
                          "source_name": (source.name if source else None) or ctx.get("source_name"),
                          "score": round(IMPACT_WEIGHT.get(impact, 0) * CRITICALITY.get(crit, 1.0)
                                         * EXPOSURE_FACTOR[exposure], 1),
                          "hndl": hndl(a_type, qv), "finding": finding})
        # each code's own clauses; algorithm-specific ones decided on the algorithms the classifier flagged, never on
        # the asset's name or sentence (#269, #289); clause_evidence is also the run assets filter's (clause=)
        for code, ref in CE.asset_clauses(row, a_codes, team):
            clause = (ref["framework"], ref["id"])
            clause_assets[clause].add(aid)
            if ref.get("evidence") != "not_recorded":
                clause_recorded[clause].add(aid)
            meta = clause_meta.setdefault(clause, {**ref, "codes": set()})
            meta["codes"].add(code)
    readiness_value, readiness_basis = readiness(classes)
    actions_top, actions_all = readiness_actions(vulnerable_groups, classes)
    frameworks: dict[str, list[dict[str, Any]]] = defaultdict(list)
    framework_assets: dict[str, set[int]] = defaultdict(set)  # distinct assets behind any clause (#270)
    framework_recorded: dict[str, set[int]] = defaultdict(set)
    for clause, assets in sorted(clause_assets.items(), key=lambda kv: (kv[0][0], -len(kv[1]))):
        meta = clause_meta[clause]
        recorded = clause_recorded.get(clause) or set()
        framework_assets[clause[0]].update(assets)
        framework_recorded[clause[0]].update(recorded)
        # #289: an algorithm clause cited for an asset whose algorithm was not recorded (by none of its codes) needs
        # evidence: it is listed for review, and a clause that has only such assets is no confirmed violation
        unrecorded = len(assets - recorded)
        note = meta.get("note") if meta.get("evidence") != "not_recorded" else None
        if unrecorded:
            note = " ".join(p for p in (f"{unrecorded} of {len(assets)} asset(s): {crypto_kb.NOT_RECORDED}", note) if p)
        frameworks[clause[0]].append({"id": meta["id"], "text": meta["text"], "source": meta["source"],
                                      "note": note, "assets": len(assets), "codes": sorted(meta["codes"]),
                                      "key": meta.get("key"), "verdict": clause_verdict(len(assets), unrecorded),
                                      **({"unrecorded": unrecorded} if unrecorded else {})})
    risky.sort(key=lambda r: (-r["score"], r["id"]))
    return {
        # pre-staging QA 3 Q1-01: what deleted sources read in this run, listed on the run's pages, counted nowhere
        "deleted_sources": deleted_sources(session, team_id, run_id, fold, history),
        "assets": sum(classes.values()),  # distinct assets: a certificate at several places once
        "asset_rows": row_count,  # the run's asset rows (coverage aside), a certificate once per place
        "pqc_classes": {c: classes.get(c, 0) for c in PQC_CLASSES},
        # why each class: basis code -> count, and the sentence for each code (CB-18 OB-8)
        "pqc_class_bases": dict(sorted(bases.items())),
        "pqc_class_basis_text": {code: CLASS_BASIS[code][1] for code in sorted(bases)},
        "pqc_class_model": PQC_CLASS_MODEL,
        "pqc_readiness_pct": readiness_value,
        "readiness_basis": readiness_basis,
        # issue #271: what raises the readiness, and which assets it leaves out and why
        "readiness_actions": actions_top,
        "readiness_actions_all": actions_all,
        "readiness_excluded": readiness_excluded(bases),
        "hndl_assets": hndl_count,
        "impacts": {k: impacts.get(k, 0) for k in IMPACT_WEIGHT},
        "top_codes": [{"code": c, "count": n, "title": (crypto_kb.entry("node", c) or {}).get("title", c)}
                      for c, n in codes.most_common(15)],
        # the run's Mosca: the snapshot taken at Start (CB-19 PR-2), else the team's now; the team's now beside it
        "mosca": mosca(grades.record_risk_model),
        "mosca_now": mosca(risk_model) if grades.now is not None else None,
        "top_risks": risky[:top],
        "exposure": {e: exposure_counts.get(e, 0) for e in EXPOSURES},
        "exposure_factors": dict(EXPOSURE_FACTOR),
        "compliance": [{"framework": fw, "clauses": items, "assets": len(framework_assets[fw]),
                        "unrecorded": len(framework_assets[fw] - framework_recorded[fw]),
                        "verdict": framework_verdict(items)}
                       for fw, items in sorted(frameworks.items())],
        "kb_version": crypto_kb.version(),
        **agility.result(),
        "pqc_context": {k: v for k, v in crypto_kb.pqc_context().items() if k in ("mosca", "expert_survey",
                                                                                 "nist_ir_8547", "z_note")},
        **grades.result(),
    }


def _host_port(value: str) -> tuple[str | None, str | None]:
    """Host and port from 'host:443', '[2001:db8::1]:443', a bare IPv6 address or a bare host; None for paths, ARNs
    and other values with colons. An IPv6 host keeps its brackets so 'openssl -connect {host}:{port}' stays valid."""
    v = (value or "").strip().split("#", 1)[0]  # '10.0.0.5:443#chain[0]': a certificate in an endpoint's chain
    m = re.match(r"^\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?$", v)
    if m:
        return f"[{m.group(1)}]", m.group(2)
    if re.fullmatch(r"[0-9A-Fa-f]*:[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*", v):  # bare IPv6 (two or more colons, hex only)
        return f"[{v}]", None
    m = re.match(r"^([A-Za-z0-9.\-]+):(\d{1,5})$", v)
    if m:
        return m.group(1), m.group(2)
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.\-]*", v):
        return v, None
    return None, None


def asset_detail(row: CbomCollectedAsset, source: CbomCollectionSource | None, *,
                 job: CbomCollectionJob | None = None, node: CbomScanNode | None = None,
                 today: _dt.date | None = None, session: Session | None = None,
                 team: dict[str, Any] | None = None) -> dict[str, Any]:
    """Everything known about one collected asset: the knowledge-base explanation of each finding code (with commands
    filled in for this host), library CVEs and end-of-life (as of the run, and today when that differs), PQC class,
    HNDL and internet exposure. ``team``: the team's regulatory profile (``regulated_entity``); read from the
    session when not given, the default profile without either, so the clauses match the run page's."""
    from backend.utilities.cbom_sources.classify import classify, shown

    facts = row.facts or {}
    if team is None:
        team = (REG_ENTITY.team_profile(session, row.team_id) if session is not None
                else dict(REG_ENTITY.DEFAULT_PROFILE))
    now = _dt.datetime.combine(today, _dt.time()) if today else _dt.datetime.utcnow()
    view = shown(row, now)  # the finding as every other view shows it: date-based rules judged today
    codes = view["finding_codes"]
    ctx: dict[str, Any] = {"name": facts.get("name") or facts.get("package") or row.name, "location": row.location,
                           "resource": facts.get("arn") or facts.get("resource") or facts.get("key_id")}
    host, port = _host_port(row.target or "")
    loc_host, loc_port = _host_port(row.location or "")
    ctx["host"] = facts.get("host") or host or loc_host or None
    ctx["port"] = facts.get("port") or port or loc_port or None
    if row.location.startswith("/"):
        ctx["path"] = row.location
    elif facts.get("path"):
        ctx["path"] = facts["path"]
    # the classifier is deterministic, so re-running it on the stored facts (as of collection time, or today when a
    # date-based rule changed the finding since) gives the sentence it wrote for each code
    verdict = classify(row.asset_type, row.algorithm, row.key_size, row.protocol, facts,
                       now if view["as_of_run"] else row.created_at)
    texts = verdict["texts"]
    ordered = [c for c in codes if c != "QUANTUM_VULNERABLE"] + [c for c in codes if c == "QUANTUM_VULNERABLE"]
    library = None
    if row.asset_type in ("crypto_library", "process_library") and facts.get("version"):
        package, version = str(facts.get("name") or facts.get("package") or ""), str(facts["version"])
        # end of life as of the run (the classifier's LIB_EOL used the run date too), and today when that differs
        as_of = (row.created_at or _dt.datetime.utcnow()).date()
        library = crypto_kb.library_status(package, version, today=as_of)
        if library:
            eol_now = (crypto_kb.library_status(package, version, today=today or _dt.date.today()) or {}).get("eol")
            changed = (eol_now or {}).get("passed") != (library.get("eol") or {}).get("passed")
            library = {**library, "cve_details": [crypto_kb.cve(c) for c in library["cves"]],
                       "eol_as_of": as_of.isoformat(), "eol_today": eol_now if changed else None}
    meta = job_metadata(job.params if job is not None else None, source, node)
    crit = str(meta["criticality"] or "medium")
    sibling = None
    if session is not None and row.run_id is not None:
        lookup = JudgedElsewhere(session=session, team_id=row.team_id, run_id=row.run_id)
        pqc_class_value, pqc_basis = graded_class(row, codes, elsewhere=lookup)
        sibling = lookup(row) if pqc_basis == "read_elsewhere" else None
    else:
        pqc_class_value, pqc_basis = graded_class(row, codes)
    exposure, exposure_basis = asset_exposure(facts, row.target, row.location, override=meta["exposure"],
                                              node_segment=meta["segment"])
    return {
        "id": row.id, "type": row.asset_type, "name": row.name, "location": row.location, "target": row.target,
        "impact": view["impact"], "finding": view["finding"], "finding_codes": codes, "as_of_run": view["as_of_run"],
        "algorithm": row.algorithm,
        # the verdict every count reads (``stored_verdict``, review 6057476173 M1): the finding dialog and the Jira
        # ticket ("Quantum vulnerable: yes / no") never call a symmetric key quantum-vulnerable
        "key_size": row.key_size, "protocol": row.protocol, "quantum_vulnerable": stored_verdict(row),
        "pqc_class": pqc_class_value,
        "pqc_class_basis": pqc_basis,
        "pqc_class_basis_text": CLASS_BASIS[pqc_basis][1],
        "pqc_class_read_elsewhere": sibling,
        "hndl": hndl(row.asset_type, stored_verdict(row)),
        "source_name": _job_source_name(job, source),
        "criticality": crit,
        "exposure": exposure,
        "exposure_basis": exposure_basis,
        "exposure_factor": EXPOSURE_FACTOR[exposure],
        "agility": AGILITY.detail(row.asset_type, codes, facts, AGILITY.node_context(job, source), row.location),
        # CB-16: which standards the asset meets or fails (FIPS 203/204/205, CNSA 2.0, SP 800-131A), with reasons
        "standards": STD.rows(verdict.get("standards")),
        "facts": facts,
        "details": [{**d, "impact": verdict["impacts"].get(d["code"]) or d["impact"]}
                    for d in crypto_kb.render("node", ordered, context=ctx, evidence=view["finding"] or "", texts=texts,
                                              title=str(row.algorithm or row.name or ""),
                                              clause_evidence=CE.evidence_by_code(row, ordered), team=team)],
        "library": library,
        "kb_version": crypto_kb.version(),
    }
