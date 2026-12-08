"""Network evidence of the team's CBOM Sources collections, shaped for D7 (Network, TLS and Crypto Protocol Assessment).

Reads the rows of each source's latest completed collection (``cert_estate.EstateInputs`` on the team view, loaded
once by ``load_team_cbom_view``) and returns plain records the PDF prints:

* ``tls_endpoints``   one record per ``host:port`` (plus SNI when the probe used one): the newest observation wins,
                      the other sources that probed it are listed (``also_seen``); full accepted-suite list per
                      protocol version with the prober's completeness flags, groups, chain, and a letter grade;
* ``ssh_endpoints``   host keys, key exchange, ciphers and MACs per endpoint (same de-duplication);
* ``appliance_configs`` Cisco IOS / ASA, FortiOS, PAN-OS, F5 BIG-IP TLS / SSH / IKE / IPsec settings with findings;
* ``ike_endpoints``   IKE gateways the probe answered (chosen proposal, weak transforms accepted, PQ support);
* ``ot_endpoints``    OPC UA endpoints (security modes, policies, user tokens) and Modbus/TCP ports. Modbus is
                      port-open evidence only: no Modbus request is ever sent (SOW 7.2 excludes active OT testing).

Rows of a source that has been deleted are left out everywhere and counted (``deleted_rows``), so a deleted source is
never "current". Pure: no database, no clock, no network.

Grade rubric (``RUBRIC``), modelled on the Qualys SSL Labs SSL Server Rating Guide (2009, updates to 2009r, May 2025):
score = 0.3 x protocol + 0.3 x key exchange + 0.4 x cipher strength, letters A >= 80, B >= 65, C >= 50, D >= 35,
E >= 20, F below; then caps. It is computed only from what the probe observed; an endpoint whose suite enumeration
was not complete gets its grade marked provisional (``*``).
"""
from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from backend.utilities.cbom_sources.cert_estate import inputs_of, is_deleted, thumbprint

TLS_VERSIONS = ("SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3")
STARTTLS_PREFIX = "starttls-"
_CHAIN = re.compile(r"#chain\[(\d+)\]")
# IANA TLS Supported Groups names of the classical groups (https://www.iana.org/assignments/tls-parameters,
# registry 8); post-quantum and hybrid group names are spelled by algid (CB-04 single source)
_IANA_GROUPS = {name.casefold(): name for name in (
    "x25519", "x448", "secp256r1", "secp384r1", "secp521r1", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144",
    "ffdhe8192", "brainpoolP256r1tls13", "brainpoolP384r1tls13", "brainpoolP512r1tls13")}
_GROUP_ALIASES = {"prime256v1": "secp256r1", "p-256": "secp256r1", "p-384": "secp384r1", "p-521": "secp521r1"}


def _post_quantum(name: Any, namespace: str | None = None) -> bool:
    """A pure or hybrid post-quantum key exchange (algid decides: CB-04)."""
    from backend.utilities.cbom_sources import algid

    text = str(name or "")
    found = algid.ssh_kex(text) if namespace == "ssh_kex" else algid.resolve(text)
    return found is not None and found.quantum in ("safe", "hybrid")

# ----------------------------------------------------------------------------- rubric
PROTOCOL_SCORE = {"SSLv2": 0, "SSLv3": 80, "TLSv1.0": 90, "TLSv1.1": 95, "TLSv1.2": 100, "TLSv1.3": 100}
GRADE_BANDS = ((80, "A"), (65, "B"), (50, "C"), (35, "D"), (20, "E"), (0, "F"))
HSTS_A_PLUS_SECONDS = 15_552_000  # SSL Labs 2009e: HSTS max-age of at least 6 months (180 days) for A+
# The Qualys SSL Labs SSL Server Rating Guide as published (github.com/ssllabs/research/wiki/SSL-Server-Rating-Guide,
# read 24 Nov 2026: changes 2009c to 2009r, 16 May 2025).  Every place this product grades differently is a
# "Divergence" row below (staging QA Q3-06).
RUBRIC = (
    ("Protocol (30 %)", ("Average of the best and the worst version offered: TLS 1.3 / 1.2 = 100, TLS 1.1 = 95, "
                        "TLS 1.0 = 90, SSL 3 = 80, SSL 2 = 0.")),
    ("Key exchange (30 %)", ("Strength of the negotiated key exchange in RSA-equivalent bits: < 512 = 20, < 1024 = 40, "
                            "< 2048 = 80, < 4096 = 90, >= 4096 = 100 (X25519 / P-256 count as 3072, P-384 / P-521 / "
                            "X448 as 7680, a finite-field DH group as its modulus size, a post-quantum hybrid group as "
                            "100). Static RSA key exchange counts the certificate key. TLS 1.3, or a TLS 1.2 ECDHE "
                            "suite, with no recorded group is ephemeral over a RFC 8446 / RFC 8422 group and scores the "
                            "2048-bit floor (ffdhe2048, the weakest such group). When the probe recorded no other key "
                            "exchange it scores 80 (the < 2048 tier), the grade is capped at B and the endpoint says "
                            "'key exchange not recorded'.")),
    ("Cipher strength (40 %)", ("Average of the strongest and the weakest accepted suite: 0 bits (NULL) = 0, < 128 = 20, "
                               "< 256 = 80, >= 256 = 100 (3DES counts 112 bits, RC4 128). Accepted suites are the "
                               "enumerated ones, the negotiated one and those the weak-class probes found accepted; "
                               "every cap below reads the same list.")),
    ("Letter", "A >= 80, B >= 65, C >= 50, D >= 35, E >= 20, else F; then the caps below (the lowest cap wins)."),
    ("Cap F", ("SSL 2 offered; SSL 3 the best protocol offered; a NULL, EXPORT or anonymous suite accepted; only RC4 "
              "suites; certificate RSA key < 1024 bits; key exchange < 1024 bits; an MD5 or MD2 signature in the "
              "served chain.")),
    ("Cap C", ("SSL 3 offered with a CBC suite, or with suites not recorded: POODLE (2009g); no TLS 1.2 (2009j; a TLS "
              "1.3-only server is not capped, see Divergence); RC4 accepted with TLS 1.1 or later (2009j); 3DES or "
              "another 64-bit block cipher (DES, IDEA, RC2) accepted with TLS 1.1 or later (2009n).")),
    ("Cap B", ("SSL 3 offered (2009h); TLS 1.0 or 1.1 offered; RC4 accepted with TLS 1.0 or SSL 3 only (2009i); no "
              "forward-secret suite accepted (2009p); no AEAD suite (2009p); certificate RSA key < 2048 or EC key < "
              "224 bits; a finite-field DH group < 2048 bits (2009j); an incomplete chain (2009i); key exchange not "
              "recorded.")),
    ("A-", ("An A with a warning: TLS 1.3 not offered (2009r); the HTTP service's HSTS header absent or invalid "
           "(2009r, when the probe read it); static RSA key exchange accepted next to forward-secret suites (a "
           "product rule, see Divergence).")),
    ("A+", ("An A with no warning, TLS 1.3 offered and an HSTS max-age of at least 180 days (2009e), and no SHA-1 "
           "signature in the chain (2009f).")),
    ("M", ("Certificate name mismatch: the probe connected with a server name (SNI) that the leaf certificate's "
          "subject alternative names (or, without them, its common name) do not cover. The letter it would have "
          "is shown beside it.")),
    ("T", ("Certificate not trusted: the leaf is expired or self-signed, the chain ends at a CA the scan node's trust "
          "store does not hold or at a root the server sends itself that is not a root of the pinned public bundle (Mozilla "
          "roots via certifi, its version recorded with each grade), or a "
          "certificate in the chain is signed with SHA-1 (2009n). The letter it would have "
          "is shown beside it. An endpoint that would get D, E or F keeps that letter, with the trust issues among its "
          "reasons (T and M are for servers that are otherwise well configured). 'trust not checked (if trusted: X)': "
          "the endpoint presented a certificate but the collector recorded no chain-trust result, so the grade is "
          "not given as if it were trusted.")),
    ("Provisional", ("A grade followed by * was computed on an incomplete suite enumeration (handshake budget used up "
                    "or a version not read); the endpoint may accept more suites than listed.")),
    ("Divergence", ("Not tested, so never a cap: Heartbleed, ROBOT, POODLE (TLS), DROWN, Ticketbleed, CVE-2014-0224, "
                   "CVE-2016-2107, the 2019 padding oracles, insecure renegotiation, CRIME, a Debian weak key, RSA "
                   "exponent 1 and HPKP (the scan node sends handshakes only, SOW 7.2).")),
    ("Divergence", ("HSTS is read only when the probe records it (hsts_max_age); a TLS endpoint without that reading "
                   "is neither A+ nor capped to A- for HSTS, and a non-HTTP service (SMTP, LDAPS, a database) is never "
                   "judged on HSTS.")),
    ("Divergence", ("Trust is judged against the scan node's own system trust store (a private CA is 'not trusted'), and "
                   "an incomplete chain is any served certificate whose issuer is neither served nor trusted while a "
                   "served certificate sits above it, or a lone leaf that names an AIA issuer; SSL Labs fetches the "
                   "missing intermediate and judges trust with browser stores.")),
    ("Divergence", ("M is judged only when the probe sent a server name: an endpoint probed by IP address has no host "
                   "name to compare (SSL Labs always tests a host name).")),
    ("Divergence", ("Forward secrecy and AEAD are judged on the suites the server accepts, not on what the SSL Labs "
                   "reference browsers negotiate: 'no forward secrecy' means no forward-secret suite is accepted at "
                   "all.")),
    ("Divergence", ("Product rule, not in the guide: static RSA key exchange accepted next to forward-secret suites is "
                   "a warning (an A becomes A-), because a client that picks it gets no forward secrecy (Mozilla "
                   "Server Side TLS: no static RSA in the Intermediate or Modern configurations).")),
    ("Divergence", ("A server that offers only TLS 1.3 is not capped at C for lacking TLS 1.2: 2009j (May 2015) predates "
                   "TLS 1.3 (RFC 8446, 2018), and TLS 1.3 alone is Mozilla's Modern configuration.")),
    ("Divergence", ("2009n's explicit penalty for suites under 112 bits has no size in the guide, so no cap of its own: "
                   "such suites are capped by the rules above (single DES by the 64-bit block rule, 40-bit EXPORT and "
                   "NULL at F) and score 0 or 20 in cipher strength.")),
    ("Divergence", ("An endpoint is identified by the address the probe used: one probed once by DNS name and once by IP "
                   "address is two rows, and an internal name that resolves to different private addresses in two "
                   "sites is one row per scan-node segment only when it is a single label or a local name (.local, "
                   ".internal, .svc ...); a fully qualified split-horizon name is one row. A private, link-local or "
                   "loopback address is one endpoint per scan-node segment (else per scan node, else per source). The same "
                   "holds for a host known by a single-label name: an SSH collector on one scan node and a host agent "
                   "on that host (its own node) correlate only when both nodes share a segment; without segments their "
                   "reads of 'web1' stay two hosts.")),
)


@dataclass(frozen=True)
class Grade:
    letter: str  # A+, A, A-, B..F, "M" (name mismatch), "T" (trust), "-" (no TLS)
    score: int | None
    provisional: bool = False
    caps: tuple[str, ...] = ()
    untrusted_letter: str = ""  # the letter ignoring trust (T) or the name mismatch (M)
    warnings: tuple[str, ...] = ()  # why an A is an A- (or not an A+)
    trust_checked: bool = True  # False: the collector recorded no chain-trust result (T, "trust not checked")

    @property
    def text(self) -> str:
        if self.letter == "-":  # no TLS at all, or too little handshake data to grade (its reason is the cap)
            return "not graded" if self.caps else "no TLS"
        base = self.letter + ("*" if self.provisional else "")
        if self.letter == "T" and not self.trust_checked:
            return f"trust not checked (if trusted: {self.untrusted_letter}{'*' if self.provisional else ''})"
        if self.letter == "T":
            return f"{base} (if trusted: {self.untrusted_letter})"
        if self.letter == "M":
            return f"{base} (if the name matched: {self.untrusted_letter})"
        return base

    @property
    def c_or_worse(self) -> bool:
        """THE "grade C or worse" rule (D7's card, the run API record): C to F, M, a T whose trust was judged, and a
        "trust not checked" T whose letter if trusted is C or worse (PR #548 review M1: a would-be C stays counted)."""
        if self.letter in ("C", "D", "E", "F", "M"):
            return True
        if self.letter == "T":
            return self.trust_checked or self.untrusted_letter in ("C", "D", "E", "F")
        return False

    @property
    def reasons(self) -> tuple[str, ...]:
        """Every reason the grade is below A+: the caps, the trust / name issues and the warnings."""
        return tuple(dict.fromkeys((*self.caps, *self.warnings)))

    def record(self) -> dict[str, Any]:
        """The grade as the run API and the endpoint dialog show it (the same object D7 prints)."""
        return {"grade": self.text, "letter": self.letter, "score": self.score, "provisional": self.provisional,
                "if_trusted": self.untrusted_letter or None, "caps": list(self.caps), "warnings": list(self.warnings),
                "trust_checked": self.trust_checked, "c_or_worse": self.c_or_worse, "model": GRADE_MODEL,
                # the pinned public roots a sent root was judged against (PR #557 review m3, #528)
                "trust_bundle": trust_bundle()}


GRADE_MODEL = "ssllabs-2009r"  # the guide version the rubric follows (RUBRIC)


def _suite_bits(name: str) -> int:
    upper = name.upper()
    if "WITH_NULL" in upper or "_NULL_" in upper or upper.endswith("_NULL") or "NULL-" in upper or "ENULL" in upper:
        return 0
    if "EXPORT" in upper or "EXP-" in upper:
        return 40
    if "DES40" in upper:
        return 40
    if "3DES" in upper or "DES-CBC3" in upper or "DES_EDE" in upper:
        return 112
    if re.search(r"(^|[_-])DES([_-]|$)", upper) or "DES_CBC" in upper:
        return 56
    if "RC4" in upper:
        return 128
    if "256" in upper or "CHACHA20" in upper:
        return 256
    if "128" in upper or "SEED" in upper or "IDEA" in upper:
        return 128
    return 128


def _band(score: float) -> str:
    return next(letter for floor, letter in GRADE_BANDS if score >= floor)


_ORDER = "ABCDEF"


def _worse(a: str, b: str) -> str:
    return a if _ORDER.index(a) >= _ORDER.index(b) else b


# RSA-equivalent strength of a named elliptic-curve / Edwards group (NIST SP 800-57 Part 1 Table 2)
_CURVE_RSA_BITS = {"x25519": 3072, "secp256r1": 3072, "p-256": 3072, "prime256v1": 3072, "brainpoolp256r1": 3072,
                   "brainpoolp256r1tls13": 3072, "secp224r1": 2048, "p-224": 2048, "x448": 7680, "secp384r1": 7680,
                   "p-384": 7680, "brainpoolp384r1": 7680, "brainpoolp384r1tls13": 7680, "secp521r1": 15360,
                   "p-521": 15360, "brainpoolp512r1": 15360, "brainpoolp512r1tls13": 15360}
_FFDHE = re.compile(r"^ffdhe(\d{4})$")
_BITS = re.compile(r"(\d{2,5})\s*bits?\b")


def _ec_rsa_bits(bits: int) -> int:
    return 15360 if bits >= 512 else 7680 if bits >= 384 else 3072 if bits >= 250 else 2048 if bits >= 224 else 1024


def _kx_bits(facts: Mapping[str, Any], static_rsa: bool, leaf_bits: int | None) -> int | None:
    """RSA-equivalent bits of the key exchange, or None when the probe recorded none. Exact tokens, never
    substrings: "DH, 2560 bits" is a 2560-bit finite-field group, not P-256 (OpenSSL ``Server Temp Key`` forms:
    "X25519, 253 bits", "ECDH, P-256, 256 bits", "ECDH, prime256v1, 256 bits", "DH, 2048 bits")."""
    if static_rsa and leaf_bits:
        return leaf_bits
    group = norm_group(facts.get("negotiated_group") or "")
    temp = str(facts.get("server_temp_key") or "")
    parts = [p.strip() for p in temp.split(",") if p.strip()]
    if _post_quantum(group) or any(_post_quantum(p) for p in parts[:2]):
        return 15360
    fold = group.casefold()
    if fold in _CURVE_RSA_BITS:
        return _CURVE_RSA_BITS[fold]
    match = _FFDHE.match(fold)
    if match:
        return int(match.group(1))
    if parts:
        kind = parts[0].casefold()
        named = next((p.casefold() for p in parts[1:] if p.casefold() in _CURVE_RSA_BITS), "")
        size = next((int(m.group(1)) for p in parts if (m := _BITS.search(p.casefold()))), None)
        if kind in _CURVE_RSA_BITS:
            return _CURVE_RSA_BITS[kind]
        if kind in ("dh", "dhe", "ffdh"):
            return size
        if kind in ("ecdh", "ecdhe"):
            return _CURVE_RSA_BITS[named] if named else (_ec_rsa_bits(size) if size else None)
    return None


# The weakest group TLS 1.3 (RFC 8446 s4.2.7: secp256r1+, x25519, x448, ffdhe2048+) and TLS 1.2 ECDHE (RFC 8422 s5.1.1:
# secp256r1+, x25519, x448) can use, in RSA-equivalent bits: ffdhe2048.
EPHEMERAL_KX_FLOOR = 2048


def _ephemeral_ec_floor(offered: Sequence[str], facts: Mapping[str, Any], upper: Sequence[str]) -> bool:
    """Whether an unrecorded key exchange is still known to be ephemeral over a group of at least
    ``EPHEMERAL_KX_FLOOR`` bits: TLS 1.3 offered or negotiated (its key exchange is always (EC)DHE over a RFC 8446
    group), or a TLS 1.2 ECDHE suite accepted.  A finite-field DHE suite (its group may be 1024 bits) or a TLS 1.2
    endpoint with only static RSA keeps the "not recorded" cap."""
    if any(("DHE" in n and "ECDHE" not in n) or re.search(r"(^|[_-])EDH[_-]", n) for n in upper):
        return False
    return "TLSv1.3" in offered or facts.get("negotiated_version") == "TLSv1.3" or any("ECDHE" in n for n in upper)


def kx_score(bits: int | None) -> int:
    """The key-exchange part of the score; an unrecorded key exchange scores the < 2048 tier (80)."""
    if bits is None:
        return 80
    return 20 if bits < 512 else 40 if bits < 1024 else 80 if bits < 2048 else 90 if bits < 4096 else 100


def _block64(upper: str) -> bool:
    """A 64-bit block cipher (SWEET32, CVE-2016-2183): DES, 3DES, IDEA and RC2.  IDEA keys are 128 bits but its block
    is 64 (RFC 5469 retires IDEA and DES from TLS for it), so the key size alone missed it (review 6058574998 F6)."""
    return _suite_bits(upper) in (56, 112) or "IDEA" in upper or "RC2" in upper


_WEAK_RULES = (  # (reason, test on the upper-case IANA / OpenSSL suite name); the grade caps read the same list
    ("NULL cipher", lambda n: _suite_bits(n) == 0),
    ("EXPORT", lambda n: "EXPORT" in n or "EXP-" in n),
    ("anonymous key exchange", lambda n: "_ANON_" in n or n.startswith(("ADH", "AECDH"))),
    ("RC4", lambda n: "RC4" in n),
    ("64-bit block (DES / 3DES / IDEA)", lambda n: _block64(n)),
)


def weak_by_name(names: Iterable[str]) -> dict[str, list[str]]:
    """Weak suites by reason, from the suite names alone (``_WEAK_RULES``)."""
    out: dict[str, list[str]] = {}
    for name in names:
        upper = str(name).upper()
        for reason, test in _WEAK_RULES:
            if test(upper):
                out.setdefault(reason, [])
                if name not in out[reason]:
                    out[reason].append(str(name))
    return out


LEGACY_WEAK_REASON = "weak cipher suite"

# The probe's weak-suite classes (``weak_ciphers_accepted`` keys) as the documents print them: one spelling each
# (staging QA stg3 Q4-07: D7 printed "static_rsa", "static rsa" and "static RSA key exchange" for one class)
WEAK_CLASS_LABELS = {"obsolete": "obsolete", "static_rsa": "static RSA key exchange", "cbc": "CBC",
                     "dhe": "finite-field DHE"}


def weak_reason_label(reason: Any) -> str:
    """The printed form of a weak-suite reason: a probe class by its label, any other reason as written."""
    text = str(reason or "").strip()
    key = text.casefold().replace(" ", "_")
    if key in WEAK_CLASS_LABELS:
        return WEAK_CLASS_LABELS[key]
    by_label = {label.casefold(): label for label in WEAK_CLASS_LABELS.values()}
    return by_label.get(text.casefold(), text.replace("_", " "))


_AEAD = re.compile(r"_GCM_|_CCM(_8)?$|_CCM(_8)?_|CHACHA20_POLY1305|-GCM-|-CCM|CHACHA20-POLY1305")


def dh_group_bits(facts: Mapping[str, Any]) -> int | None:
    """The finite-field DH group size the probe recorded (``dh_bits``, an ffdheNNNN group or the OpenSSL
    ``Server Temp Key`` "DH, 2048 bits"), or None."""
    raw = facts.get("dh_bits")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
        return raw
    match = _FFDHE.match(norm_group(facts.get("negotiated_group") or "").casefold())
    if match:
        return int(match.group(1))
    parts = [p.strip() for p in str(facts.get("server_temp_key") or "").split(",") if p.strip()]
    if parts and parts[0].casefold() in ("dh", "dhe", "ffdh"):
        return next((int(m.group(1)) for p in parts if (m := _BITS.search(p.casefold()))), None)
    return None


def dhe_suite_acceptable(suite: Any, dh_bits: int | None) -> bool:
    """A finite-field DHE suite with an AEAD cipher (GCM, CCM, ChaCha20-Poly1305) over a group of at least 2048 bits
    is not weak (Mozilla Server Side TLS "Intermediate" lists DHE-RSA-AES128/256-GCM and DHE-RSA-CHACHA20-POLY1305
    with ffdhe2048; staging QA stg4 N4: MySQL's five DHE-2048 AEAD suites were listed as weak)."""
    upper = str(suite or "").upper()
    return bool(dh_bits and dh_bits >= EPHEMERAL_KX_FLOOR and ("DHE" in upper or "EDH" in upper)
                and "ECDHE" not in upper and _AEAD.search(upper))


def weak_classes(facts: Mapping[str, Any]) -> dict[str, list[str]]:
    """The probe's weak classes (``weak_ciphers_accepted``) without the DHE AEAD suites over a group of at least
    2048 bits (``dhe_suite_acceptable``): the one reading of the probe's classes every view prints."""
    raw = facts.get("weak_ciphers_accepted") if isinstance(facts.get("weak_ciphers_accepted"), Mapping) else {}
    bits = dh_group_bits(facts)
    out: dict[str, list[str]] = {}
    for reason, suites in raw.items():
        kept = [str(s) for s in suites if s and not (str(reason) == "dhe" and dhe_suite_acceptable(s, bits))] \
            if isinstance(suites, (list, tuple)) else []
        if kept:
            out[str(reason)] = kept
    return out


# a name rule's reason says more than the probe's generic "obsolete" class: a suite RC4 names is "RC4", never
# "obsolete; RC4" (staging QA stg4 N4: one suite, two reason texts)
_NAMED_REASONS = frozenset(reason for reason, _test in _WEAK_RULES)


def one_reason_text(reasons: Iterable[Any]) -> list[str]:
    """The reasons of one weak suite, each printed once (``weak_reason_label``), the generic "obsolete" class dropped
    when a name rule names the reason."""
    out: list[str] = []
    seen: set[str] = set()
    items = [str(r) for r in reasons if str(r)]
    named = any(r in _NAMED_REASONS for r in items)
    for reason in items:
        label = weak_reason_label(reason)
        if (named and label == "obsolete") or label.casefold() in seen:
            continue
        seen.add(label.casefold())
        out.append(reason)
    return out


def stored_weak_suites(rows: Any, dh_bits: int | None = None) -> list[dict[str, Any]]:
    """The weak-suite rows a stored ``net`` block lists, with the pre-Q4-01 generic reason re-tested per suite.

    Code-scan facts stored before the per-suite fix carried ``"weak cipher suite"`` on EVERY suite of a declared list
    (a strong ECDHE-GCM suite included).  Such a row is re-classified by name (``weak_by_name``): a strong suite is
    dropped, a weak one gets its own reason.  Rows with a real reason pass through unchanged."""
    out: list[dict[str, Any]] = []
    for row in rows if isinstance(rows, (list, tuple)) else ():
        if not isinstance(row, Mapping):
            if row:
                out.append({"suite": str(row), "reasons": []})
            continue
        reasons = one_reason_text(row.get("reasons") or ())
        suite = str(row.get("suite") or "")
        if reasons and set(reasons) <= {"dhe", WEAK_CLASS_LABELS["dhe"]} and dhe_suite_acceptable(suite, dh_bits):
            continue
        if reasons and set(reasons) == {LEGACY_WEAK_REASON} and suite:
            # a legacy row may hold a whole colon-joined list as one "suite" (review m5): one row per weak suite
            for part in dict.fromkeys(p for p in re.split(r"[,:\s]+", suite) if p):
                why = list(weak_by_name([part]))
                if why:
                    out.append({**row, "suite": part, "reasons": why})
            continue
        out.append({**row, "reasons": reasons})
    # one row per suite: a suite stored once per probe class (the roll-up's net block) reads as one row, its reasons
    # printed once each (staging QA stg4 N4)
    merged: dict[str, dict[str, Any]] = {}
    for row in out:
        key = str(row.get("suite") or "")
        if key in merged:
            merged[key]["reasons"] = one_reason_text([*merged[key]["reasons"], *row["reasons"]])
        else:
            merged[key] = row
    return list(merged.values())


def net_weak_suites(net: Any) -> list[dict[str, Any]]:
    """``stored_weak_suites`` of a posture fact's ``net`` block, with the DH group size it records (``dh_bits``)."""
    net = net if isinstance(net, Mapping) else {}
    raw = net.get("dh_bits")
    bits = int(raw) if isinstance(raw, (int, str)) and not isinstance(raw, bool) and str(raw).isdigit() else None
    return stored_weak_suites(net.get("weak_suites"), bits)


def _chain_facts(chain: Sequence[Any] | None) -> list[Mapping[str, Any]]:
    out = []
    for item in chain or ():
        facts = getattr(item, "facts", item)
        if isinstance(facts, Mapping):
            out.append(facts)
    return out


def chain_issues(chain: Sequence[Any] | None) -> dict[str, bool]:
    """What the served chain says about trust (the certificate rows at ``host:port#chain[i]``, CB-17 link facts):
    ``incomplete`` (classify's CHAIN_INCOMPLETE rule: an issuer neither served nor trusted with a served certificate
    above it, or a lone leaf naming an AIA issuer), ``untrusted`` (the top of the chain is issued by a CA the node's
    trust store does not hold and it is not a gap, or a self-signed root the server sent that is not a public root:
    ``sent_root_untrusted``), ``sha1`` (a served certificate other than a self-signed root is
    signed with SHA-1), ``md5`` (MD5 / MD2 signature)."""
    facts = _chain_facts(chain)
    incomplete = untrusted = sha1 = md5 = unchecked = False
    for f in facts:
        sig = str(f.get("sig_alg") or "").upper().replace("-", "")
        if "MD5" in sig or "MD2" in sig:
            md5 = True
        elif "SHA1" in sig and not f.get("self_signed"):
            sha1 = True
        if sent_root_untrusted(f, len(facts)):
            untrusted = True
        if sent_root_unchecked(f, len(facts)):
            unchecked = True
        if f.get("chain_issuer") != "missing":
            continue
        gap = f.get("chain_top") is False
        lone_leaf = f.get("chain_top") is True and not f.get("is_ca") and f.get("aia_ca_issuers") is True
        if gap or lone_leaf:
            incomplete = True
        elif f.get("chain_top") is True:
            untrusted = True
    return {"incomplete": incomplete, "untrusted": untrusted and not incomplete, "sha1": sha1, "md5": md5,
            "root_unchecked": unchecked and not untrusted}


# The public trust anchors a root the server sends itself is judged against (staging QA stg4 N2). A pinned snapshot
# in the repo (``data/public_root_spkis.json``), never the installed certifi: a dependency bump must not silently
# re-grade stored runs (PR #557 review m3, the #528 rule). Its ``version`` is in every grade record
# (``trust_bundle``) and in the run results cache key; changing the roots means regenerating the file with a new
# version.
PUBLIC_ROOTS_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "public_root_spkis.json")
_PUBLIC_ROOTS: tuple[str, frozenset[str]] | None = None


def _load_public_roots() -> tuple[str, frozenset[str]]:
    global _PUBLIC_ROOTS
    if _PUBLIC_ROOTS is None:
        try:
            with open(PUBLIC_ROOTS_PATH, encoding="utf-8") as fh:
                doc = json.load(fh)
            _PUBLIC_ROOTS = (str(doc["version"]), frozenset(str(v).casefold() for v in doc["spki_sha256"]))
        except (OSError, ValueError, KeyError, TypeError):  # no snapshot: nothing is publicly trusted, and it says so
            _PUBLIC_ROOTS = ("none", frozenset())
    return _PUBLIC_ROOTS


def public_root_spkis() -> frozenset[str]:
    """SHA-256 of the SubjectPublicKeyInfo of every root in the pinned public bundle (``PUBLIC_ROOTS_PATH``), the same
    digest the scan node records as ``spki_sha256``."""
    return _load_public_roots()[1]


def trust_bundle() -> str:
    """The pinned public bundle's identity (``mozilla-certifi-<version>``): part of every grade's inputs."""
    return _load_public_roots()[0]


def _sent_root(f: Mapping[str, Any], served: int) -> bool:
    return served >= 2 and f.get("chain_issuer") == "self" and f.get("chain_top") is True and f.get("is_ca") is True


def sent_root_untrusted(f: Mapping[str, Any], served: int) -> bool:
    """A self-signed CA certificate the server sent itself at the top of a chain (``chain_issuer`` self,
    ``chain_top``) is trusted only if that root is a trust anchor (staging QA stg4 N2: MySQL sending its private lab
    root graded A while PostgreSQL from the same CA, which does not send it, graded T). The scan node records no trust
    result for a sent root, so it is trusted only when its key is a root of the pinned public bundle; a lone
    self-signed leaf is the "self-signed leaf certificate" rule instead. A sent root without its key digest (an older
    collector row) is not judged here: ``sent_root_unchecked``."""
    if not _sent_root(f, served):
        return False
    spki = str(f.get("spki_sha256") or "").casefold()
    return bool(spki) and spki not in public_root_spkis()


def sent_root_unchecked(f: Mapping[str, Any], served: int) -> bool:
    """A sent root whose key digest was not recorded: its trust cannot be judged (PR #557 review nit: "trust not
    checked", never T)."""
    return _sent_root(f, served) and not str(f.get("spki_sha256") or "").strip()


def _names_cover(name: str, leaf: Mapping[str, Any]) -> bool | None:
    """Whether the leaf's names cover ``name`` (RFC 6125: one left-most ``*`` label); None when the leaf names none."""
    sans = [str(v).strip().casefold() for v in (leaf.get("san") or leaf.get("sans") or []) if str(v).strip()]
    sans = [v.split(":", 1)[1] if v.startswith(("dns:", "ip:")) else v for v in sans]
    if not sans:
        cn = re.search(r"(?:^|,)\s*CN\s*=\s*([^,]+)", str(leaf.get("subject") or ""), re.IGNORECASE)
        sans = [cn.group(1).strip().casefold()] if cn else []
    if not sans:
        return None
    host = name.strip().casefold().rstrip(".")
    for pattern in sans:
        if pattern == host:
            return True
        if pattern.startswith("*.") and host.count(".") >= 2 and host.split(".", 1)[1] == pattern[2:]:
            return True
    return False


def _hsts_seconds(facts: Mapping[str, Any]) -> int | None:
    """The HSTS max-age the probe read: seconds, 0 for no header, ``HSTS_INVALID`` for a value that is not a
    non-negative whole number (SSL Labs 2009r: "HSTS disabled or invalid" is a warning, review 6058574998 F6: a
    malformed value was "not recorded"), None when the probe did not read it."""
    raw = facts.get("hsts_max_age")
    if raw is None and isinstance(facts.get("hsts"), Mapping):
        raw = facts["hsts"].get("max_age")
    if raw is None and facts.get("hsts") is False:
        return 0
    if raw is None:
        return None
    if isinstance(raw, bool):
        return HSTS_INVALID
    if isinstance(raw, int):
        return raw if raw >= 0 else HSTS_INVALID
    if isinstance(raw, float):  # a JSON number that is whole (31536000.0) is that number
        return int(raw) if raw.is_integer() and raw >= 0 else HSTS_INVALID
    text = str(raw).strip()
    # ASCII digits only: "²".isdigit() is True but int("²") raises (review 6060688856 n1); RFC 6797 s6.1.1 max-age is
    # delta-seconds, 1*DIGIT, i.e. ASCII
    return int(text) if text.isascii() and text.isdigit() else HSTS_INVALID


HSTS_INVALID = -1


_HTTP_SERVICES = frozenset({"tls", "https", "http"})


def grade_tls(facts: Mapping[str, Any], as_of: Any = None, chain: Sequence[Any] | None = None) -> Grade:
    """The SSL Labs-style grade of one probed TLS endpoint (see ``RUBRIC``); ``as_of`` (a date) decides whether the
    leaf certificate has expired (no clock is read here); ``chain``: the served chain's certificate facts (or
    ``ChainCert`` records), for the incomplete-chain cap and the T and M grades."""
    if facts.get("tls") is False or facts.get("tls_offered") is False or facts.get("plaintext_only"):
        return Grade("-", None)
    versions = facts.get("versions") if isinstance(facts.get("versions"), Mapping) else {}
    # the negotiated version was offered too, also when the per-version probes did not record it (Q4-05)
    negotiated = facts.get("negotiated_version")
    offered = [v for v in TLS_VERSIONS if versions.get(v) is True or (v == negotiated and versions.get(v) is None)]
    suites = accepted_suites(facts)
    names = [n for items in suites.values() for n in items] or [str(s) for s in facts.get("ciphers") or []]
    if not names and facts.get("negotiated_cipher"):
        names = [str(facts["negotiated_cipher"])]
    # the suites the weak-class probes found accepted are accepted suites too: a light probe that enumerates nothing
    # but finds an anonymous suite must not grade on the negotiated suite alone (pre-staging QA 3, N2: "T (if
    # trusted: B)", score 97, for an endpoint accepting TLS_ECDH_anon_WITH_AES_128_CBC_SHA)
    probed = weak_probe_suites(facts)
    if not names and offered and probed:
        # only the weak-class probes listed suites: they are not the server's accepted list (review 6151264901 M1:
        # 10.232.0.101:443 graded B 96 on them alone). A NULL, EXPORT or anonymous hit decides by itself (F); anything
        # else leaves too little handshake data to grade.
        fatal = [r for r in ("NULL cipher", "EXPORT", "anonymous key exchange") if r in weak_by_name(probed)]
        if fatal:
            return Grade("F", None, caps=("NULL, EXPORT or anonymous suite accepted",))
        return Grade("-", None, caps=("not enough handshake data to grade",))
    names += [n for n in probed if n not in names]
    if not offered or not names:
        return Grade("-", None, caps=("not enough handshake data to grade",))
    protocol = (PROTOCOL_SCORE[offered[-1]] + PROTOCOL_SCORE[offered[0]]) / 2
    leaf = facts.get("leaf") if isinstance(facts.get("leaf"), Mapping) else {}
    leaf_bits = _int(leaf.get("key_size"))
    weak = facts.get("weak_ciphers_accepted") if isinstance(facts.get("weak_ciphers_accepted"), Mapping) else {}
    upper = [n.upper() for n in names]
    # forward secrecy: an (EC)DHE suite, its OpenSSL alias EDH- (EDH-RSA-DES-CBC3-SHA, review 6058574998 F6), or TLS 1.3
    # without a per-version enumeration, a negotiated TLS 1.3 handshake or a negotiated key-exchange group (a group is
    # ephemeral (EC)DHE: static RSA has none) is forward secrecy too (review 6151264901 M1); an enumeration that lists
    # no forward-secret suite still decides
    negotiated_group = norm_group(facts.get("negotiated_group") or facts.get("group"))
    has_fs = any("ECDHE" in n or "DHE" in n or re.search(r"(^|[_-])EDH[_-]", n)
                 or n.startswith(("TLS_AES_", "TLS_CHACHA20_")) for n in upper) \
        or (not suites and (facts.get("negotiated_version") == "TLSv1.3"
                            or (bool(negotiated_group) and not _is_sentinel_group(negotiated_group))))
    static_rsa = bool(weak.get("static_rsa")) or any(re.match(r"TLS_RSA_WITH", n) for n in names)
    kx = _kx_bits(facts, static_rsa and not has_fs, leaf_bits)
    if kx is None and _ephemeral_ec_floor(offered, facts, upper):
        kx = EPHEMERAL_KX_FLOOR  # staging QA stg3 Q4-06: TLS 1.3 / ECDHE without a recorded group is not "unrecorded"
    bits = [_suite_bits(n) for n in names]
    strong, weakest = max(bits), min(bits)
    cipher = sum((0 if b == 0 else 20 if b < 128 else 80 if b < 256 else 100) for b in (strong, weakest)) / 2
    score = round(0.3 * protocol + 0.3 * kx_score(kx) + 0.4 * cipher)
    letter, caps, warnings = _band(score), [], []

    def cap(to: str, why: str) -> None:
        nonlocal letter
        if _worse(to, letter) == to and to != letter:
            letter = to
        caps.append(why)

    by_reason = weak_by_name(names)
    modern = [v for v in ("TLSv1.1", "TLSv1.2", "TLSv1.3") if v in offered]
    modern_names = [n.upper() for v in modern for n in suites.get(v, [])] if suites else (upper if modern else [])
    if suites and probed and str(facts.get("weak_cipher_probe_version") or "") in modern:
        modern_names += [n.upper() for n in probed]
    issues = chain_issues(chain)
    key_alg = str(leaf.get("key_alg") or "").upper()
    # F
    if "SSLv2" in offered:
        cap("F", "SSL 2 offered")
    if offered[-1] == "SSLv3":
        cap("F", "SSL 3 is the best protocol offered")
    if any(r in by_reason for r in ("NULL cipher", "EXPORT", "anonymous key exchange")):
        cap("F", "NULL, EXPORT or anonymous suite accepted")
    if "RC4" in by_reason and all("RC4" in n for n in upper):
        cap("F", "only RC4 suites accepted")
    if leaf_bits and key_alg.startswith("RSA") and leaf_bits < 1024:
        cap("F", f"certificate RSA key {leaf_bits} bits")
    if issues["md5"] or "MD5" in str(leaf.get("sig_alg") or "").upper():
        cap("F", "MD5 or MD2 signature in the served chain")
    if kx is None:
        cap("B", "key exchange not recorded (scored as < 2048 bits)")
    elif kx < 1024:
        cap("F", f"key exchange {kx} bits")
    # C
    if "TLSv1.2" not in offered and "TLSv1.3" not in offered:
        cap("C", "no TLS 1.2 or TLS 1.3")
    if "RC4" in by_reason:
        if any("RC4" in n for n in modern_names):
            cap("C", "RC4 accepted with TLS 1.1 or later")
        else:
            cap("B", "RC4 accepted")
    if "64-bit block (DES / 3DES / IDEA)" in by_reason:
        if any(_block64(n) for n in modern_names):
            cap("C", "3DES or another 64-bit block cipher accepted with TLS 1.1 or later")
        else:
            cap("B", "3DES or another 64-bit block cipher accepted (TLS 1.0 or SSL 3 only)")
    # SSL 3 (review 6039899144 M3).  SSL Labs Server Rating Guide 2009g (15 Oct 2014): "Cap to C if vulnerable to
    # POODLE"; 2009h (30 Oct 2014): "Cap to B if SSL 3 is supported".  POODLE (CVE-2014-3566) is the SSL 3 CBC padding
    # oracle: SSL 3 with any CBC suite is vulnerable by construction (RFC 7568 s1 deprecates SSL 3 for it), so the
    # handshake data shows it and it is not an untested vulnerability.  Every SSL 3 block cipher is CBC; only RC4
    # (capped by its own rule) and NULL (F) are not.  SSL 3 suites the probe did not list are taken as CBC.
    if "SSLv3" in offered and offered[-1] != "SSLv3":
        ssl3 = [n.upper() for n in suites.get("SSLv3", [])] if suites else []
        cbc = [n for n in ssl3 if "RC4" not in n and _suite_bits(n) != 0]
        if cbc or not ssl3:
            cap("C", "SSL 3 offered with a CBC suite (POODLE)" if cbc
                else "SSL 3 offered, its suites not recorded (taken as CBC: POODLE)")
    # B
    if "SSLv3" in offered and offered[-1] != "SSLv3":
        cap("B", "SSL 3 offered")
    if "TLSv1.0" in offered or "TLSv1.1" in offered:
        cap("B", "TLS 1.0 / 1.1 offered")
    if not has_fs:
        cap("B", "no forward secrecy (no ECDHE, DHE or TLS 1.3 suite accepted)")
    elif static_rsa:
        warnings.append("static RSA key exchange accepted next to forward-secret suites")
    if not any("GCM" in n or "CHACHA20" in n or "CCM" in n or n.startswith("TLS_AES_") for n in upper):
        cap("B", "no AEAD suite (CBC only)")
    if leaf_bits and ((key_alg.startswith("RSA") and leaf_bits < 2048) or (key_alg.startswith("EC") and leaf_bits < 224)):
        cap("B", f"certificate {key_alg or 'key'} {leaf_bits} bits")
    temp = str(facts.get("server_temp_key") or "").casefold()
    if kx is not None and 1024 <= kx < 2048 and (temp.startswith(("dh,", "dhe,")) or norm_group(
            facts.get("negotiated_group")).startswith("ffdhe")):
        cap("B", f"finite-field DH group {kx} bits")
    if issues["incomplete"]:
        cap("B", "incomplete chain: the server does not send an intermediate certificate")
    # A- / A+ (2009e, 2009r)
    service = str(facts.get("service") or facts.get("protocol_label") or "tls").casefold()
    hsts = _hsts_seconds(facts) if service in _HTTP_SERVICES else None
    if "TLSv1.3" not in offered:
        warnings.append("TLS 1.3 not offered")
    if hsts == HSTS_INVALID:
        warnings.append("HSTS max-age invalid")
    elif hsts is not None and hsts <= 0:
        warnings.append("HSTS not set")
    if letter == "A" and warnings:
        letter = "A-"
    elif letter == "A" and hsts is not None and hsts >= HSTS_A_PLUS_SECONDS and not issues["sha1"] \
            and "SHA1" not in str(leaf.get("sig_alg") or "").upper().replace("-", ""):
        letter = "A+"
    enumeration = facts.get("enumeration") if isinstance(facts.get("enumeration"), Mapping) else {}
    complete_map = facts.get("cipher_suites_complete") if isinstance(facts.get("cipher_suites_complete"), Mapping) \
        else {}
    provisional = enumeration.get("complete") is False or any(v is False for v in complete_map.values())
    trust = []
    if leaf.get("self_signed") is True:
        trust.append("self-signed leaf certificate")
    if _expired(leaf.get("not_after"), as_of):
        trust.append("expired leaf certificate")
    if issues["untrusted"]:
        trust.append("chain ends at a CA the scan node does not trust")
    if issues["sha1"] or ("SHA1" in str(leaf.get("sig_alg") or "").upper().replace("-", "")
                          and leaf.get("self_signed") is not True):
        trust.append("SHA-1 signature in the served chain")
    if trust and letter in ("D", "E", "F"):
        # T is the grade of a server that is otherwise well configured (Qualys, "New Grades for Trust (T) and Mismatch
        # (M) Issues", 2014): a D, E or F stays itself (review 6151264901 n2), the trust issues listed with its reasons
        return Grade(letter, score, provisional, tuple(caps + trust), warnings=tuple(warnings))
    if trust:
        return Grade("T", score, provisional, tuple(caps + trust), untrusted_letter=letter, warnings=tuple(warnings))
    server_name = str(facts.get("sni") or facts.get("server_name") or "").strip()
    if server_name and not re.fullmatch(r"[0-9.:\[\]a-fA-F]+", server_name) and leaf:
        covered = _names_cover(server_name, leaf)
        if covered is False and letter in ("D", "E", "F"):
            return Grade(letter, score, provisional, tuple(caps + [f"certificate does not name {server_name}"]),
                         warnings=tuple(warnings))
        if covered is False:
            return Grade("M", score, provisional, tuple(caps + [f"certificate does not name {server_name}"]),
                         untrusted_letter=letter, warnings=tuple(warnings))
    # staging QA stg3 Q4-05: the endpoint presented a certificate, but no served certificate carries the chain-trust
    # link facts (an older collector, or one that reads the certificate without judging trust): never graded as if
    # trusted, so one endpoint reads the same in every team ("trust not checked", the letter "if trusted" beside it)
    if issues.get("root_unchecked") and letter not in ("D", "E", "F"):
        return Grade("T", score, provisional, tuple(caps + [TRUST_ROOT_NOT_CHECKED]), untrusted_letter=letter,
                     warnings=tuple(warnings), trust_checked=False)
    if chain is not None and (leaf or chain) and letter not in ("D", "E", "F") \
            and not any("chain_issuer" in f for f in _chain_facts(chain)):
        return Grade("T", score, provisional, tuple(caps + [TRUST_NOT_CHECKED]), untrusted_letter=letter,
                     warnings=tuple(warnings), trust_checked=False)
    return Grade(letter, score, provisional, tuple(caps), warnings=tuple(warnings))


TRUST_NOT_CHECKED = "trust not checked: the collector recorded no chain-trust result for the served certificate"
TRUST_ROOT_NOT_CHECKED = ("trust not checked: the server sends its root certificate, and the collector recorded no key "
                          "digest to compare with the public roots")


def _expired(not_after: Any, as_of: Any) -> bool:
    import datetime as _dt

    if as_of is None or not not_after:
        return False
    try:
        return _dt.date.fromisoformat(str(not_after)[:10]) < (as_of.date() if isinstance(as_of, _dt.datetime) else as_of)
    except ValueError:
        return False


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def norm_group(name: Any) -> str:
    text = str(name or "").strip()
    fold = text.casefold()
    fold = _GROUP_ALIASES.get(fold, fold)
    if fold in _IANA_GROUPS:
        return _IANA_GROUPS[fold]
    if _post_quantum(text):
        from backend.utilities.cbom_sources import algid

        found = algid.resolve(text)
        return found.name if found is not None and found.name else text
    return text


def _is_sentinel_group(name: str) -> bool:
    """What a tool prints when no group was negotiated ("<NULL>", "none"): never a group (tls_suites.SENTINELS)."""
    from backend.utilities.cbom_sources.tls_suites import SENTINELS

    return name.strip().casefold() in SENTINELS


def weak_probe_suites(facts: Mapping[str, Any]) -> list[str]:
    """The suites the weak-class probes found accepted (``weak_ciphers_accepted``: class -> suite names), once each."""
    weak = facts.get("weak_ciphers_accepted") if isinstance(facts.get("weak_ciphers_accepted"), Mapping) else {}
    out: list[str] = []
    for items in weak.values():
        for name in items if isinstance(items, (list, tuple)) else ():
            if name and str(name) not in out:
                out.append(str(name))
    return out


def accepted_suites(facts: Mapping[str, Any]) -> dict[str, list[str]]:
    """Accepted cipher suites per protocol version (IANA names), as the probe recorded them."""
    raw = facts.get("cipher_suites") if isinstance(facts.get("cipher_suites"), Mapping) else {}
    out: dict[str, list[str]] = {}
    for version in TLS_VERSIONS:
        items = raw.get(version)
        if not isinstance(items, (list, tuple)):
            continue
        names = []
        for item in items:
            name = item.get("name") if isinstance(item, Mapping) else item
            if name and str(name) not in names:
                names.append(str(name))
        if names:
            out[version] = names
    return out


# ----------------------------------------------------------------------------- de-duplication
def _rows(view: Any, node_types: Iterable[str]) -> tuple[list[Any], int]:
    wanted = set(node_types)
    rows, deleted = [], 0
    for item in inputs_of(view).rows:
        if str(getattr(item, "node_type", "")) not in wanted:
            continue
        if is_deleted(item.collection):
            deleted += 1
            continue
        rows.append(item)
    return rows, deleted


def endpoint_key(item: Any) -> str:
    """``host:port`` as the probe recorded it (the location without its ``#fragment``), plus ``/sni`` when the probe
    sent a server name other than the host: what D7 prints and looks the chain up by.  The SNI is compared with the
    host exactly, case-insensitively (review 6039899144 M1: ``sni not in base`` was a substring test)."""
    from backend.utilities.cbom_sources.resource_identity import split_endpoint

    location = str(item.row.get("location") or "") if isinstance(item.row, Mapping) else ""
    base = location.split("#", 1)[0] or str(getattr(item, "target", "") or "")
    facts = item.facts if isinstance(item.facts, Mapping) else {}
    sni = str(facts.get("sni") or facts.get("server_name") or "").strip()
    host = split_endpoint(base)[0].casefold().rstrip(".")
    return f"{base}/{sni}" if sni and sni.casefold().rstrip(".") != host else base


def endpoint_group(item: Any) -> str:
    """Which rows are ONE endpoint: ``resource_identity.endpoint_identity`` (host case-folded, SNI compared exactly,
    and the collection's network scope for a private address or a single-label name), the rule the run fold and the
    team view's ``link_resources`` use (review 6039899144 M1, M2, m7)."""
    from backend.utilities.cbom_sources.resource_identity import endpoint_identity

    location = str(item.row.get("location") or "") if isinstance(item.row, Mapping) else ""
    collection = getattr(item, "collection", None)
    return endpoint_identity(location, item.facts if isinstance(item.facts, Mapping) else {},
                             getattr(item, "target", None), network=str(getattr(collection, "network_scope", "") or ""),
                             machine=str(getattr(collection, "machine_scope", "") or ""))


@dataclass(frozen=True)
class Observed:
    """The newest observation of one endpoint, and the other sources that saw it."""

    key: str
    item: Any
    also_seen: tuple[str, ...] = ()

    @property
    def facts(self) -> Mapping[str, Any]:
        return self.item.facts if isinstance(self.item.facts, Mapping) else {}

    @property
    def source(self) -> str:
        return str(self.item.collection.label)

    @property
    def codes(self) -> tuple[str, ...]:
        row = self.item.row if isinstance(self.item.row, Mapping) else {}
        return tuple(str(c) for c in (row.get("collector_codes") or row.get("finding_codes") or []))

    @property
    def impact(self) -> str:
        row = self.item.row if isinstance(self.item.row, Mapping) else {}
        return str(row.get("impact") or "")


def dedupe(items: Sequence[Any], key=None) -> list[Observed]:
    """One ``Observed`` per group of rows, the newest kept.  Default (endpoints): grouped by ``endpoint_group``, keyed
    and printed by the kept row's ``endpoint_key``; a ``key`` given groups and keys by it."""
    group, shown = (endpoint_group, endpoint_key) if key is None else (key, key)
    groups: dict[str, list[Any]] = {}
    for item in items:
        groups.setdefault(group(item), []).append(item)
    out = []
    for members in groups.values():
        members = sorted(members, key=lambda i: (i.collection.observed_at, i.collection.job_id), reverse=True)
        others = tuple(dict.fromkeys(m.collection.label for m in members[1:] if m.collection.label
                                     != members[0].collection.label))
        out.append(Observed(shown(members[0]), members[0], others))
    if key is None:
        # two endpoints with one printed address are two networks' hosts (``endpoint_group`` keeps them apart): name
        # the scope so the rows and their fact ids stay distinct
        printed: dict[str, int] = {}
        for observed in out:
            printed[observed.key] = printed.get(observed.key, 0) + 1
        out = [replace(o, key=f"{o.key} ({_scope_label(o.item)})") if printed[o.key] > 1 else o for o in out]
    out.sort(key=lambda o: _sort_key(o.key))
    return out


def _scope_label(item: Any) -> str:
    """"segment dc2" / "node 7" / the source name: where a private endpoint was read (``Collection.network_scope``)."""
    collection = getattr(item, "collection", None)
    scope = str(getattr(collection, "network_scope", "") or "")
    kind, _sep, value = scope.partition(":")
    if kind in ("segment", "node") and value:
        return f"{kind} {value}"
    return str(getattr(collection, "label", "") or scope or "unscoped")


def chain_key(location: Any, item: Any) -> str:
    """The ``chain_index`` key of a row: its ``host:port`` plus the scope of a private host (two sites' "10.0.0.5:443"
    present two different chains, review 6039899144 M2)."""
    from backend.utilities.cbom_sources.resource_identity import scope_suffix, split_endpoint

    base = str(location or "").split("#", 1)[0]
    collection = getattr(item, "collection", None)
    return base + scope_suffix(split_endpoint(base)[0], network=str(getattr(collection, "network_scope", "") or ""),
                               machine=str(getattr(collection, "machine_scope", "") or ""))


def _sort_key(key: str) -> tuple:
    host, _sep, rest = key.partition(":")
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return (0, tuple(int(p) for p in parts), _int(rest.split("/")[0]) or 0, key)
    return (1, (), 0, key.casefold())


# ----------------------------------------------------------------------------- TLS
@dataclass(frozen=True)
class ChainCert:
    index: int
    subject: str
    issuer: str
    not_after: str
    thumbprint: str
    key: str
    # the link facts the grade reads (CB-17: chain_issuer, chain_top, is_ca, self_signed, sig_alg, aia_ca_issuers)
    facts: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)


@dataclass(frozen=True)
class TlsEndpoint:
    observed: Observed
    service: str
    starttls: bool
    grade: Grade
    suites: Mapping[str, Sequence[str]]
    suites_complete: Mapping[str, bool]
    groups: tuple[str, ...]
    chain: tuple[ChainCert, ...] = ()
    not_read: tuple[str, ...] = field(default=())

    @property
    def key(self) -> str:
        return self.observed.key


_CHAIN_FACTS = ("chain_issuer", "chain_top", "is_ca", "self_signed", "sig_alg", "aia_ca_issuers", "spki_sha256")


def chain_index(certs: Sequence[Any]) -> dict[str, tuple[ChainCert, ...]]:
    """``host:port`` -> the certificates its handshake presented, by chain position (``#chain[i]`` locations). Built
    once per document in one pass over the certificate rows, so the lookup per endpoint is a dict read (a
    5,000-endpoint, 10,000-certificate estate is linear, not quadratic)."""
    found: dict[str, dict[int, ChainCert]] = {}
    for item in certs:
        location = str(item.row.get("location") or "")
        match = _CHAIN.search(location)
        if not match:
            continue
        slots = found.setdefault(chain_key(location, item), {})
        index = int(match.group(1))
        if index in slots:
            continue  # the first row read for this position wins (rows come newest collection first per source)
        facts = item.facts if isinstance(item.facts, Mapping) else {}
        key = f"{facts.get('key_alg') or ''} {facts.get('key_size') or facts.get('curve') or ''}".strip()
        slots[index] = ChainCert(index, str(facts.get("subject") or ""), str(facts.get("issuer") or ""),
                                 str(facts.get("not_after") or ""), thumbprint(facts), key,
                                 {k: facts.get(k) for k in _CHAIN_FACTS if k in facts})
    return {endpoint: tuple(slots[i] for i in sorted(slots)) for endpoint, slots in found.items()}


def superseded_by_enabled(rows: Sequence[Any]) -> list[Any]:
    """``rows`` without a disabled source's read of a ``host:port`` that an enabled source read later (staging QA stg3
    Q4-04: a 21-day-old "not graded" read of 10.232.0.45:443 by the disabled "Lab network" printed next to the
    enabled source's newer 10.232.0.45:443/shop.lab).  The newest read from an enabled source wins; a disabled
    source's read that nothing newer replaces stays."""
    newest: dict[str, Any] = {}
    for item in rows:
        if getattr(item.collection, "source_enabled", True):
            key = chain_key(item.row.get("location") if isinstance(item.row, Mapping) else "", item)
            at = item.collection.observed_at
            newest[key] = max(newest.get(key, at), at)
    out = []
    for item in rows:
        key = chain_key(item.row.get("location") if isinstance(item.row, Mapping) else "", item)
        if not getattr(item.collection, "source_enabled", True) and key in newest \
                and newest[key] >= item.collection.observed_at:
            continue
        out.append(item)
    return out


def tls_endpoints(view: Any) -> tuple[list[TlsEndpoint], int]:
    """(unique TLS endpoints, rows left out because their source was deleted)."""
    rows, deleted = _rows(view, ("tls_endpoint",))
    rows = superseded_by_enabled(rows)
    certs, _d = _rows(view, ("certificate",))
    certs.sort(key=lambda i: (i.collection.observed_at, i.collection.job_id), reverse=True)  # newest read wins
    chains = chain_index(certs)
    out = []
    for observed in dedupe(rows):
        facts = observed.facts
        service = str(facts.get("service") or facts.get("protocol_label") or "tls")
        # a tool's "<NULL>" / "none" is no group (Q4-04: D7 printed a literal <NULL>)
        groups = [norm_group(g) for g in (facts.get("groups") or []) if g and not _is_sentinel_group(str(g))]
        if facts.get("negotiated_group") and not _is_sentinel_group(str(facts["negotiated_group"])) \
                and norm_group(facts["negotiated_group"]) not in groups:
            groups.insert(0, norm_group(facts["negotiated_group"]))
        complete = facts.get("cipher_suites_complete") if isinstance(facts.get("cipher_suites_complete"), Mapping) \
            else {}
        enumeration = facts.get("enumeration") if isinstance(facts.get("enumeration"), Mapping) else {}
        row = observed.item.row if isinstance(observed.item.row, Mapping) else {}
        chain = chains.get(chain_key(row.get("location") or getattr(observed.item, "target", ""), observed.item), ())
        out.append(TlsEndpoint(
            observed=observed, service=service, starttls=service.startswith(STARTTLS_PREFIX),
            grade=grade_tls(facts, getattr(view, "as_of", None), chain), suites=accepted_suites(facts),
            suites_complete={str(k): bool(v) for k, v in complete.items()}, groups=tuple(dict.fromkeys(groups)),
            chain=chain,
            not_read=tuple(str(x) for x in (enumeration.get("not_complete") or [])[:12])))
    return out, deleted


def tls_net(endpoint: TlsEndpoint, evidence: str) -> dict[str, Any]:
    """The endpoint as a posture fact with a ``net`` block (the vocabulary of the D7 tables)."""
    facts = endpoint.observed.facts
    versions = facts.get("versions") if isinstance(facts.get("versions"), Mapping) else {}
    key_map = (("SSLv3", "SSLv3"), ("TLSv1.0", "1.0"), ("TLSv1.1", "1.1"), ("TLSv1.2", "1.2"), ("TLSv1.3", "1.3"))
    # Q4-05: the negotiated version was offered, whatever the per-version probes recorded ("TLS 1.3 unknown" beside
    # "negotiated TLSv1.3" contradicted itself)
    negotiated = str(facts.get("negotiated_version") or "")
    if any(negotiated == name for name, _s in key_map) and versions.get(negotiated) is None:
        versions = {**versions, negotiated: True}
    protocols = {short: ("offered" if versions.get(name) is True else "not_offered" if versions.get(name) is False
                         else "unknown") for name, short in key_map}
    offered = [name for name, _s in key_map if versions.get(name) is True]

    def label(name: str) -> str:
        return name.replace("TLSv", "TLS ") if name.startswith("TLSv") else name

    weak_map = weak_classes(facts)
    # the probe's weak classes and the name rules the grade caps on (RC4, 3DES, NULL, EXPORT, anon), one row per suite
    reasons: dict[str, list[str]] = {}
    for reason, suites in sorted(weak_map.items()):
        for suite in suites if isinstance(suites, (list, tuple)) else ():
            reasons.setdefault(str(suite), []).append(str(reason))  # the class key; printed by weak_reason_label
    for reason, suites in weak_by_name([n for items in endpoint.suites.values() for n in items]).items():
        for suite in suites:
            if reason not in reasons.setdefault(suite, []):
                reasons[suite].append(reason)
    weak = [{"suite": suite, "reasons": one_reason_text(why)} for suite, why in reasons.items()]
    leaf = facts.get("leaf") if isinstance(facts.get("leaf"), Mapping) else {}
    scsv = facts.get("fallback_scsv")
    downgrade = "" if scsv is None else ("TLS_FALLBACK_SCSV supported" if scsv else "TLS_FALLBACK_SCSV not supported")
    if facts.get("downgrade_exposed") is True:
        downgrade = "downgrade exposed"
    net: dict[str, Any] = {
        "endpoint": endpoint.key, "evidence": evidence, "protocols": protocols,
        "min": label(offered[0]) if offered else "", "max": label(offered[-1]) if offered else "",
        "weak_suites": weak, "kx": {"curves": list(endpoint.groups)},
        "fs": "RSA key exchange accepted" if weak_map.get("static_rsa") else "",
        "downgrade": downgrade, "grade": endpoint.grade.text,
    }
    if facts.get("tls") is False or facts.get("tls_offered") is False:
        net["min"] = net["max"] = "no TLS"
    if leaf:
        net["certificate"] = {
            "subject": leaf.get("subject") or "", "issuer": leaf.get("issuer") or "",
            "not_before": leaf.get("not_before") or "", "not_after": leaf.get("not_after") or "",
            "signature_algorithm": leaf.get("sig_alg") or "", "key_size": leaf.get("key_size") or "",
            "chain": f"{len(endpoint.chain) or facts.get('chain_length') or 1} certificate(s) presented",
        }
    seen = endpoint.observed.source + (f" (also: {', '.join(endpoint.observed.also_seen)})"
                                       if endpoint.observed.also_seen else "")
    return {"id": f"sources-endpoint:{endpoint.key}", "kind": "tls_endpoint", "address": endpoint.key,
            "name": str(endpoint.observed.item.row.get("title") or endpoint.key), "evidence": evidence, "net": net,
            "finding_codes": list(endpoint.observed.codes), "impact": endpoint.observed.impact, "location": seen}


# ----------------------------------------------------------------------------- SSH
def ssh_endpoints(view: Any) -> tuple[list[Observed], int]:
    rows, deleted = _rows(view, ("ssh_endpoint",))
    return dedupe(rows), deleted


def ssh_host_keys(observed: Observed) -> list[str]:
    facts = observed.facts
    keys = facts.get("host_keys") if isinstance(facts.get("host_keys"), list) else []
    out = []
    for key in keys:
        if isinstance(key, Mapping):
            fp = str(key.get("fingerprint") or "")
            out.append(f"{key.get('type') or '?'} {key.get('bits') or ''}".strip() + (f" {fp}" if fp else ""))
    if not out and isinstance(facts.get("host_key"), Mapping):
        hk = facts["host_key"]
        out.append(f"{hk.get('key_type') or '?'} {hk.get('bits') or ''}".strip())
    return out


def ssh_pq_kex(observed: Observed) -> bool:
    return any(_post_quantum(k, "ssh_kex") for k in observed.facts.get("kex") or [])


def _union(*lists: Any) -> list[str]:
    out: list[str] = []
    for items in lists:
        for item in items or []:
            if str(item) not in out:
                out.append(str(item))
    return out


def ssh_algorithms(observed: Observed) -> dict[str, list[str]]:
    facts = observed.facts
    return {
        "kex": [k for k in _union(facts.get("kex")) if not k.startswith(("ext-info", "kex-strict"))],
        "host_key_algs": _union(facts.get("host_key_algs")),
        "ciphers": _union(facts.get("ciphers_c2s"), facts.get("ciphers_s2c"), facts.get("ciphers")),
        "macs": _union(facts.get("macs_c2s"), facts.get("macs_s2c"), facts.get("macs")),
    }


# ----------------------------------------------------------------------------- appliances, IKE, OT
APPLIANCE_KINDS = {"tls": "TLS", "ssh": "SSH", "ike_policy": "IKE proposal", "ipsec_policy": "IPsec transform"}


def appliance_configs(view: Any) -> tuple[list[Observed], int]:
    rows, deleted = _rows(view, ("appliance_config",))

    def key(item: Any) -> str:
        facts = item.facts if isinstance(item.facts, Mapping) else {}
        return f"{facts.get('appliance') or item.target or ''}|{facts.get('kind') or ''}|{facts.get('section') or ''}"

    out = dedupe(rows, key)
    out.sort(key=lambda o: (_sort_key(str(o.facts.get("appliance") or "")), str(o.facts.get("kind") or ""),
                            str(o.facts.get("section") or "")))
    return out, deleted


def appliance_settings(observed: Observed) -> str:
    facts = observed.facts
    kind = str(facts.get("kind") or "")
    parts: list[str] = []

    def add(label: str, value: Any) -> None:
        if isinstance(value, (list, tuple)):
            value = ", ".join(str(v) for v in value)
        if value not in (None, "", []):
            parts.append(f"{label}: {value}")

    if kind == "tls":
        add("protocols", facts.get("protocols"))
        add("ciphers", facts.get("ciphers"))
        add("cipher group", facts.get("cipher_group"))
    elif kind == "ssh":
        add("versions", facts.get("versions"))
        add("kex", facts.get("kex"))
        add("ciphers", facts.get("ciphers"))
        add("MACs", facts.get("macs"))
        add("DH min bits", facts.get("dh_min_bits"))
    elif kind in ("ike_policy", "ipsec_policy"):
        add("IKE version", facts.get("version"))
        add("encryption", facts.get("encryption"))
        add("integrity", facts.get("integrity"))
        add("DH groups", facts.get("groups"))
        add("PFS", facts.get("pfs"))
        add("lifetime", facts.get("lifetime"))
    else:
        for k, v in sorted(facts.items()):
            if k not in ("vendor", "vendor_label", "appliance", "section", "kind") and isinstance(v, (str, int, list)):
                add(k, v)
    return "; ".join(parts)


def ike_endpoints(view: Any) -> tuple[list[Observed], int]:
    rows, deleted = _rows(view, ("ike_endpoint",))
    return dedupe(rows), deleted


def ike_summary(observed: Observed) -> dict[str, str]:
    facts = observed.facts
    v2 = facts.get("ikev2") if isinstance(facts.get("ikev2"), Mapping) else {}
    v1 = facts.get("ikev1") if isinstance(facts.get("ikev1"), Mapping) else {}
    versions = [name for name, side in (("IKEv2", v2), ("IKEv1", v1)) if side.get("supported")]
    chosen = v2.get("chosen") if isinstance(v2.get("chosen"), Mapping) else {}
    chosen_text = ", ".join(f"{k} {v}" for k, v in chosen.items() if v) or (
        ", ".join(f"{k} {v}" for k, v in (v1.get("chosen") or {}).items() if v)
        if isinstance(v1.get("chosen"), Mapping) else str(v1.get("chosen") or ""))
    weak = []
    for name, side in (("IKEv2", v2), ("IKEv1", v1)):
        for cls, state in (side.get("weak") or {}).items() if isinstance(side.get("weak"), Mapping) else ():
            accepted = state.get("accepted") if isinstance(state, Mapping) else None
            if accepted:
                weak.append(f"{name} {cls}: {', '.join(str(a) for a in accepted)}")
    pq = v2.get("pq") if isinstance(v2.get("pq"), Mapping) else {}
    return {
        "versions": ", ".join(versions) or "none answered",
        "chosen": chosen_text,
        "weak": "; ".join(weak),
        "aggressive": "accepted" if v1.get("aggressive") is True or v1.get("aggressive_mode") is True else "",
        "pq": ("yes" + (f" ({pq.get('method')})" if pq.get("method") else "")) if pq.get("supported") else
              ("no" if pq else "not tested"),
        "unknown": "; ".join(str(u) for u in (facts.get("unknown") or [])[:4]),
    }


def ot_endpoints(view: Any) -> tuple[list[Observed], list[Observed], int]:
    """(OPC UA endpoints, Modbus/TCP endpoints, rows of deleted sources)."""
    rows, deleted = _rows(view, ("ot_endpoint",))
    found = dedupe(rows)
    opcua = [o for o in found if str(o.facts.get("service") or o.item.row.get("protocol_version") or "") == "opcua"]
    modbus = [o for o in found if str(o.facts.get("service") or "") == "modbus"]
    return opcua, modbus, deleted


def opcua_summary(observed: Observed) -> dict[str, str]:
    facts = observed.facts
    endpoints = facts.get("endpoints") if isinstance(facts.get("endpoints"), list) else []
    tokens: list[str] = []
    for ep in endpoints:
        for token in (ep.get("user_tokens") or []) if isinstance(ep, Mapping) else []:
            text = str(token.get("type") or token.get("token_type") or token) if isinstance(token, Mapping) else str(token)
            if text not in tokens:
                tokens.append(text)
    policies = [str(p).rsplit("#", 1)[-1] for p in facts.get("policies") or []]
    return {
        "application": str(facts.get("application_name") or facts.get("application_uri") or ""),
        "modes": ", ".join(str(m) for m in facts.get("modes") or []) or (
            "discovery refused" if facts.get("discovery") == "refused" else ""),
        "policies": ", ".join(policies),
        "tokens": ", ".join(tokens[:8]),
        "endpoints": str(len(endpoints)),
    }


__all__ = ["chain_index", "chain_issues", "kx_score", "weak_by_name", "APPLIANCE_KINDS", "GRADE_BANDS", "GRADE_MODEL",
           "PROTOCOL_SCORE", "RUBRIC", "ChainCert", "Grade", "Observed",
           "TlsEndpoint", "accepted_suites", "appliance_configs", "appliance_settings", "dedupe", "endpoint_group", "endpoint_key",
           "grade_tls", "ike_endpoints", "ike_summary", "norm_group", "opcua_summary", "ot_endpoints",
           "ssh_algorithms", "ssh_endpoints", "ssh_host_keys", "ssh_pq_kex", "tls_endpoints", "tls_net"]
