"""Choose the CVSS v3.1 number shown on a finding.

A published score is used only when a scanner matched a specific product
vulnerability and the offline record has a v3 vector that is not a weakness-class
identifier (``vex_inherent``). The record is shown with whoever scored it when
that is stored: the CVE Numbering Authority, then NVD, then CISA's ADP. One
unattributed vector is shown as unattributed. Nothing is read from the network.

Every other finding gets a ZeroShield assessment: the eight CVSS v3.1 base
metrics, the vector, and the reason a published score is not available. The
number is the FIRST equation in ``v31``, not the older impact table.

Exploit Code Maturity is applied only when the finding already says it is on
CISA's Known Exploited Vulnerabilities list. That value is High, whose weight is
1, the same as Not Defined, so the number does not rise.
"""
from __future__ import annotations

import re
from typing import Any

from backend.utilities.cvss.v31 import CvssError, rating_of, score_vector

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE-\d+")

# Advisory findings whose CVE is a version match, not "this algorithm is weak".
_VERSION_MATCH_CODES = {"VULNERABLE_CRYPTO_LIBRARY", "LIBRARY_CVE_RANGE", "KNOWN_TLS_VULNERABILITY"}

_PUBLISHER_RANK = {"CNA": 0, "NVD": 1, "CISA-ADP": 2}

# Reviewed base vectors. Each reason states the metric that is not obvious.
# Scores are computed, never copied from a CVE.
_CODE_VECTOR: dict[str, tuple[str, str]] = {
    "WEAK_PADDING": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "No CVE names a vulnerable version of a product on this asset. PKCS#1 v1.5 encryption is exposed to a Bleichenbacher oracle (CWE-780). Attack Complexity is High because the attacker needs a padding oracle and many chosen ciphertexts. Confidentiality is High because a successful oracle recovers the plaintext.",
    ),
    "WEAK_CIPHER_MODE": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "No CVE names a vulnerable version of a product on this asset. ECB mode leaks equality of plaintext blocks (CWE-329). Confidentiality is Low because the attacker learns structure, not necessarily the full plaintext. Attack Complexity is Low because the mode itself reveals that structure.",
    ),
    "WEAK_PROTOCOL": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:L/A:N",
        "No CVE names a vulnerable implementation on this service. A protocol version below TLS 1.2 is a weakness class, not one CVE. Attack Complexity is High and User Interaction is Required because a practical break needs a position on the path and a victim. Confidentiality is High and integrity is Low for the reasonable worst case of a downgrade or oracle against that version.",
    ),
    "WEAK_RNG": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "No CVE names a vulnerable version of a product on this asset. The key, IV, or nonce comes from a generator that is not a cryptographic random number generator (CWE-338). Attack Complexity is High because predicting the output depends on the generator's state, which the attacker does not automatically have. Confidentiality and integrity of the data that material protects are High.",
    ),
    "STATIC_IV": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "No CVE names a vulnerable version of a product on this asset. A constant IV or nonce reaches a cipher (CWE-329). Attack Complexity is Low because the value does not change. Confidentiality is High for the modes this breaks; integrity is Low.",
    ),
    "REUSED_NONCE": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "No CVE names a vulnerable version of a product on this asset. The same nonce protects more than one message (CWE-323). For an AEAD mode that reuse is enough to recover plaintext and to forge. Attack Complexity is Low. Confidentiality and integrity are High.",
    ),
    "HARDCODED_KEY": (
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "No CVE names a vulnerable version of a product on this asset. A key is embedded in the source or configuration (CWE-321). FIRST scores Privileges Required as None for a hard-coded credential. Attack Vector is Local because the evidence is the file, not a demonstrated network service. Confidentiality and integrity of what the key protects are High.",
    ),
    "STATIC_SALT": (
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "No CVE names a vulnerable version of a product on this asset. A password-based key derivation uses a constant salt (CWE-760). Attack Vector is Local. Confidentiality is Low because the salt makes precomputation possible; it does not by itself reveal every password.",
    ),
    "WEAK_KDF_ITERATIONS": (
        "CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "No CVE names a vulnerable version of a product on this asset. The key-derivation cost is below the published floor (CWE-916). Attack Vector is Local and Attack Complexity is High because the attacker still has to guess the password. Confidentiality of the derived key is High once that guess succeeds.",
    ),
    "WEAK_RSA_EXPONENT": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "No CVE names a vulnerable version of a product on this asset. The RSA public exponent is 3, below the FIPS 186-5 floor. Attack Complexity is High because exploitation depends on the padding and the message. Confidentiality and integrity are High for the reasonable worst case.",
    ),
    "EXPIRED_CERTIFICATE": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "An expired certificate is not a CVE. Clients that honor the date refuse the connection. The reasonable worst case scored here is a person choosing to continue (User Interaction Required), after which confidentiality and integrity of the session are High.",
    ),
    "WEAK_CERTIFICATE_SIGNATURE": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N",
        "No CVE names this certificate. The signature algorithm is collision-prone, so a second preimage or a chosen-prefix collision can produce a certificate the relying party accepts. Attack Complexity is High. Integrity is High. Confidentiality is None because the flaw forges a name, it does not decrypt traffic by itself.",
    ),
    "WEAK_CERTIFICATE_KEY": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "No CVE names this certificate. Its public key is below the size floor. Attack Complexity is High because the modulus has not been shown to be factorable at will. Confidentiality and integrity of what the key protects are High.",
    ),
    "SELF_SIGNED_LEAF": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        "A self-signed end-entity certificate is not a CVE. Nothing stops an attacker presenting another self-signed certificate except a person who accepts the warning. User Interaction is Required. Confidentiality and integrity of the session are High.",
    ),
    "UNENCRYPTED_AT_REST": (
        "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "Missing encryption at rest is not a CVE on a product version. Attack Vector is Local and Privileges Required is Low: the attacker needs access to the storage. Confidentiality is High.",
    ),
    "UNENCRYPTED_IN_TRANSIT": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Cleartext transport is not a CVE on a product version. A party on the path can read and change the data. Attack Complexity is Low. Confidentiality and integrity are High.",
    ),
    "TLS_VERIFICATION_DISABLED": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Disabling TLS server verification is not a CVE on a product version. An attacker must be on the path (Attack Complexity High). Confidentiality and integrity of the connection are High.",
    ),
    "PLAINTEXT_LISTENER": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "A listener without TLS is not a CVE on a product version. The service accepts the data in the clear. Confidentiality and integrity are High.",
    ),
    "CUSTOM_CRYPTO": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "A private cryptographic construction is not a CVE. Attack Complexity is High because the construction has not been shown to be broken at will. Confidentiality and integrity are High for the reasonable worst case (CWE-1240).",
    ),
    "VULNERABLE_CRYPTO_LIBRARY": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "The scanner named a vulnerable library and the offline record has no CVSS v3 vector for that advisory. The metrics are the reasonable worst case for an unspecified memory or logic flaw in a network-facing library: no privileges, no user interaction, and full loss of confidentiality, integrity, and availability. Replace this assessment when the advisory's own vector is stored.",
    ),
    # Reviewed DAST weakness vectors aligned with OWASP ZAP, Burp Suite, AWS Security Hub, and FIRST CVSS v3.1.
    "DAST_WEAK_CSP": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "No CVE applies to an HTTP response header policy. Content-Security-Policy allows 'unsafe-inline' or 'unsafe-eval' (CWE-693), weakening defense-in-depth against XSS. Attack Complexity is High and User Interaction is Required because exploitation also requires an injection point and a victim session. Confidentiality and integrity impact are Low.",
    ),
    "DAST_MISSING_CSP": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "No CVE applies to a missing HTTP response header. Absence of Content-Security-Policy (CWE-693) removes browser-side script-origin defense-in-depth. Attack Complexity is High and User Interaction is Required; confidentiality and integrity impact are Low.",
    ),
    "DAST_CSP_NONPROD_HOSTS": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "No CVE applies to a Content-Security-Policy header. A production CSP allows staging, UAT, or sandbox origins (CWE-693), widening the trusted script/frame surface. Attack Complexity is High and User Interaction is Required; confidentiality and integrity impact are Low.",
    ),
    "DAST_MISSING_HSTS": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "No CVE applies to a missing HTTP response header. Absence of Strict-Transport-Security on HTTPS (CWE-319) requires an active on-path attacker and user navigation to downgrade a connection. Attack Complexity is High and User Interaction is Required; confidentiality and integrity impact are Low.",
    ),
    "DAST_MISSING_REFERRER_POLICY": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No CVE applies to a missing HTTP response header. Without Referrer-Policy (CWE-200), browsers may include full URLs in cross-origin Referer headers. Attack Complexity is High and User Interaction is Required; only limited confidentiality exposure occurs.",
    ),
    "DAST_MISSING_COOP": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No CVE applies to a missing HTTP response header. Without Cross-Origin-Opener-Policy (CWE-1021), cross-origin popups may retain a window opener reference. Attack Complexity is High and User Interaction is Required; confidentiality impact is Low.",
    ),
    "DAST_MISSING_XFO": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "No CVE applies to a missing HTTP response header. Absence of X-Frame-Options and CSP frame-ancestors (CWE-1021) permits UI redressing (clickjacking) when a victim visits a crafted page. Attack Complexity is High and User Interaction is Required; integrity impact is Low.",
    ),
    "DAST_MISSING_XCTO": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No CVE applies to a missing HTTP response header. Without X-Content-Type-Options: nosniff (CWE-693), legacy MIME sniffing requires attacker-controlled upload content and user interaction. Confidentiality impact is Low.",
    ),
    "DAST_TOKEN_IN_URL": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "No CVE applies to a URL parameter design flaw. Placing an anti-CSRF or session token in a query string (CWE-598) exposes the token to browser history, proxy logs, and Referer headers. Attack Complexity is High and User Interaction is Required because an attacker must obtain the leaked URL while the token is valid; without proven CSRF bypass, confidentiality impact is Low.",
    ),
    "DAST_MISSING_FORM_CSRF": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "No CVE applies to a passive form observation. A POST form without an apparent anti-CSRF token field (CWE-352) has not been actively exploited; Attack Complexity is High and User Interaction is Required with Low integrity impact.",
    ),
    "DAST_INSECURE_COOKIE": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "No CVE applies to a Set-Cookie flag omission. Missing Secure, HttpOnly, or SameSite attributes weaken cookie transport/script/cross-site isolation. Attack Complexity is High and User Interaction is Required; confidentiality and integrity impact are Low.",
    ),
    "DAST_MIXED_CONTENT": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "No CVE applies to mixed HTTP/HTTPS page references (CWE-319). An on-path attacker could tamper with or observe the plaintext subresource when a user loads the page. Attack Complexity is High and User Interaction is Required.",
    ),
    "DAST_PASSWORD_OVER_HTTP": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "No CVE applies to serving a password form over plaintext HTTP (CWE-319). An on-path attacker can capture submitted credentials (Confidentiality and Integrity High; Attack Complexity High).",
    ),
    "DAST_CONFIRMED_XSS": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "Confirmed cross-site scripting (CWE-79) with active request/response proof. A victim must load the crafted page (User Interaction Required) and script executes in the victim browser context (Scope Changed; Confidentiality and Integrity Low).",
    ),
    "DAST_CONFIRMED_SQLI": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "Confirmed SQL injection (CWE-89) with active request/response proof. Unauthenticated network exploitation compromises database confidentiality, integrity, and availability.",
    ),
    "DAST_OUTDATED_FRAMEWORK": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
        "End-of-Life web framework version indicator (CWE-1104) observed from response markup or URL structure. Attack Complexity is High because exploitability depends on the exact deployed patch level and exposed handlers; confidentiality, integrity, and availability impact are Low until version-specific CVEs are confirmed.",
    ),
    "DAST_OUTDATED_JS_LIBRARY": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "Outdated or End-of-Life client-side JavaScript library (CWE-1104) referenced by the page. Attack Complexity is High and User Interaction is Required; confidentiality and integrity impact are Low.",
    ),
    "DAST_STATIC_ASSET_MISSING_HEADERS": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Static script or stylesheet assets omit baseline hardening headers such as X-Content-Type-Options: nosniff or Strict-Transport-Security (CWE-693). Attack Complexity is High and User Interaction is Required; impact is Low.",
    ),
    "DAST_INVALID_CORS_HEADER": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Access-Control-Allow-Origin uses a non-standard wildcard or multi-origin list (CWE-942), which browsers ignore. Indicates misconfigured CORS policy; impact is Low.",
    ),
}

_CWE_VECTOR: dict[str, tuple[str, str]] = {
    "CWE-89": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "This finding has no published CVSS vector. It is SQL injection (CWE-89). The reasonable worst case is a network attack with no privileges and no user interaction that reads, changes, and stops the database.",
    ),
    "CWE-78": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "This finding has no published CVSS vector. It is OS command injection (CWE-78). The reasonable worst case is a network attack that runs commands as the service account, with full loss of confidentiality, integrity, and availability.",
    ),
    "CWE-94": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "This finding has no published CVSS vector. It is code injection (CWE-94). The reasonable worst case is the same as command injection: the attacker runs code in the service.",
    ),
    "CWE-79": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "This finding has no published CVSS vector. It is cross-site scripting (CWE-79). A victim must load the page (User Interaction Required). Scope is Changed because the script runs in the victim's browser, outside the vulnerable server. Confidentiality and integrity of that session are Low.",
    ),
    "CWE-22": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "This finding has no published CVSS vector. It is path traversal (CWE-22). The reasonable worst case reads files the service can read. Integrity and availability are None because the evidence does not show a write.",
    ),
    "CWE-798": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "This finding has no published CVSS vector. It is a hard-coded credential (CWE-798). FIRST scores Privileges Required as None for that weakness. The reasonable worst case is a network service that accepts the credential, with full loss of confidentiality, integrity, and availability.",
    ),
    "CWE-295": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "This finding has no published CVSS vector. Certificate validation is disabled or wrong (CWE-295). The attacker must be on the path, so Attack Complexity is High. Confidentiality and integrity of the connection are High.",
    ),
    "CWE-319": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "This finding has no published CVSS vector. The channel is cleartext (CWE-319). A party on the path can read and change the data. Attack Complexity is Low.",
    ),
    "CWE-327": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "This finding has no published CVSS vector. It names a broken or risky cryptographic algorithm (CWE-327) without saying which one. Attack Complexity is High because the break is not known to be at will. Confidentiality is High.",
    ),
    "CWE-326": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "This finding has no published CVSS vector. The key is shorter than the required strength (CWE-326). Attack Complexity is High. Confidentiality and integrity are High.",
    ),
    "CWE-338": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "This finding has no published CVSS vector. The random numbers are not from a cryptographic generator (CWE-338). Attack Complexity is High. Confidentiality and integrity of the material are High.",
    ),
    "CWE-321": (
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "This finding has no published CVSS vector. A cryptographic key is hard-coded (CWE-321). Attack Vector is Local because the evidence is the file. Privileges Required is None. Confidentiality and integrity are High.",
    ),
    "CWE-352": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "This finding has no published CVSS vector. It is Cross-Site Request Forgery (CWE-352). A victim must visit an attacker-controlled page (User Interaction Required); confidentiality and integrity impact for the forged action are Low.",
    ),
    "CWE-598": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "This finding has no published CVSS vector. Sensitive information or a token is sent in a URL query string (CWE-598). Attack Complexity is High and User Interaction is Required; confidentiality exposure is Low.",
    ),
    "CWE-693": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "This finding has no published CVSS vector. It is a defense-in-depth protection mechanism weakness (CWE-693, such as weak or missing CSP). Attack Complexity is High and User Interaction is Required; confidentiality and integrity impact are Low.",
    ),
    "CWE-1021": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "This finding has no published CVSS vector. It is an improper restriction of rendered UI layers or cross-origin window isolation (CWE-1021). Attack Complexity is High and User Interaction is Required; impact is Low.",
    ),
    "CWE-1104": (
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "This finding has no published CVSS vector. It identifies use of an unmaintained or outdated third-party component (CWE-1104). Attack Complexity is High and User Interaction is Required; confidentiality and integrity impact are Low.",
    ),
}

_FALLBACK = {
    "critical": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "high": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "medium": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
}


def _codes(row: dict[str, Any]) -> list[str]:
    raw = row.get("finding_codes") or row.get("collector_codes") or []
    return [c for c in raw if isinstance(c, str) and c]


def _cwes(row: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for key in ("cwe", "cwes", "cwe_id"):
        value = row.get(key)
        if isinstance(value, str):
            found.extend(_CWE_RE.findall(value))
        elif isinstance(value, (list, tuple)):
            for item in value:
                found.extend(_CWE_RE.findall(str(item)))
    return list(dict.fromkeys(found))


def _cve_ids(row: dict[str, Any]) -> list[str]:
    found: list[str] = []
    raw = row.get("cves")
    if isinstance(raw, dict):
        for key, value in raw.items():
            found.extend(_CVE_RE.findall(str(key)))
            found.extend(_CVE_RE.findall(str(value)))
    elif isinstance(raw, (list, tuple)):
        for item in raw:
            if isinstance(item, dict):
                found.extend(_CVE_RE.findall(str(item.get("id") or item.get("cve") or "")))
            else:
                found.extend(_CVE_RE.findall(str(item)))
    elif isinstance(raw, str):
        found.extend(_CVE_RE.findall(raw))
    for key in ("vuln_id", "cve", "cve_id"):
        found.extend(_CVE_RE.findall(str(row.get(key) or "")))
    return list(dict.fromkeys(cid.upper() for cid in found))


def _publisher(value: Any) -> str | None:
    """Name the scorer only when the record itself names that organization."""
    text = str(value or "").strip().lower().replace("_", "-")
    if text == "cna":
        return "CNA"
    if text in {"nvd", "nvd@nist.gov"}:
        return "NVD"
    if text == "cisa-adp":
        return "CISA-ADP"
    return None


def _kb():
    from backend.utilities.cbom_sources.crypto_kb import cve
    return cve


def _class_cve(cve_id: str) -> bool:
    rec = _kb()(cve_id) or {}
    return bool(rec.get("vex_inherent"))


def _version_confirmed(row: dict[str, Any]) -> bool:
    if row.get("version_guessed_from"):
        return False
    codes = set(_codes(row))
    return bool(codes & _VERSION_MATCH_CODES or row.get("cvss_vector") or row.get("cvss_scores") or row.get("vuln_id"))


def _candidate_from_record(cve_id: str, record: dict[str, Any], publisher: str | None) -> dict[str, Any] | None:
    vector = record.get("vector")
    if not isinstance(vector, str) or not vector.strip():
        return None
    try:
        scored = score_vector(vector)
    except CvssError:
        return None
    return {"cve": cve_id, "publisher": publisher, "vector": vector, "scored": scored}


def published_candidates(row: dict[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
    """Attributed v3 vectors for specific CVEs, and class-CVE ids that were refused."""
    if not _version_confirmed(row):
        refused = [cid for cid in _cve_ids(row) if _class_cve(cid)]
        return [], refused
    candidates: list[dict[str, Any]] = []
    refused: list[str] = []
    scores = row.get("cvss_scores")
    if isinstance(scores, list):
        for item in scores:
            if not isinstance(item, dict):
                continue
            raw_id = item.get("cve") if isinstance(item.get("cve"), str) else item.get("id")
            if isinstance(raw_id, str) and _CVE_RE.fullmatch(raw_id.strip()):
                cid = raw_id.strip().upper()
            else:
                ids = _cve_ids(row)
                cid = ids[0] if len(ids) == 1 else ""
            if not cid:
                continue
            if _class_cve(cid):
                refused.append(cid)
                continue
            got = _candidate_from_record(cid, item, _publisher(item.get("source") or item.get("publisher")))
            if got:
                candidates.append(got)
    vector = row.get("cvss_vector")
    if isinstance(vector, str) and vector.strip():
        ids = _cve_ids(row)
        cid = ids[0] if ids else ""
        if cid and _class_cve(cid):
            refused.append(cid)
        else:
            got = _candidate_from_record(cid, {"vector": vector}, _publisher(row.get("cvss_source")))
            if got:
                candidates.append(got)
    for cid in _cve_ids(row):
        if _class_cve(cid):
            refused.append(cid)
            continue
        rec = _kb()(cid) or {}
        cvss = rec.get("cvss") if isinstance(rec.get("cvss"), dict) else None
        if cvss:
            got = _candidate_from_record(cid, cvss, _publisher(cvss.get("source")))
            if got:
                candidates.append(got)
    return candidates, list(dict.fromkeys(refused))


def _pick_published(candidates: list[dict[str, Any]]) -> dict[str, Any] | None:
    attributed = [c for c in candidates if c["publisher"] in _PUBLISHER_RANK]
    pool = attributed or candidates
    if not pool:
        return None
    pool.sort(key=lambda c: _PUBLISHER_RANK.get(c["publisher"], 9))
    return pool[0]


def _int_or_none(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(float(str(value).strip()))
    except (TypeError, ValueError):
        return None


def _quantum_assessment(row: dict[str, Any]) -> tuple[str, str] | None:
    codes = set(_codes(row))
    quantum = "QUANTUM_VULNERABLE" in codes or row.get("quantum_vulnerable") is True
    if not quantum:
        return None
    primitive = str(row.get("primitive") or row.get("algorithm_type") or "").lower()
    name = str(row.get("algorithm_name") or row.get("title") or row.get("algorithm") or "").lower()
    signature = primitive in {"signature", "sig"} or any(tok in name for tok in ("ecdsa", "eddsa", "dsa", "rsa"))
    agree = primitive in {"key-agree", "kem", "key-agreement"} or any(tok in name for tok in ("ecdh", "dh", "x25519"))
    if agree and "rsa" not in name and primitive != "pke":
        impact = "C:H/I:N/A:N"
        vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
        what = "A key-agreement or KEM private key would reveal session keys (confidentiality)."
    elif signature and primitive == "signature":
        impact = "C:N/I:H/A:N"
        vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N"
        what = "A signature key would allow forged signatures (integrity)."
    elif "rsa" in name or primitive == "pke":
        impact = "C:H/I:H/A:N"
        vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
        what = "An RSA key is used for key transport and for signatures, so the reasonable worst case is loss of confidentiality and integrity."
    else:
        impact = "C:H/I:N/A:N"
        vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
        what = "The recorded primitive does not say the key signs, so only confidentiality is scored."
    reason = (
        "CVSS has no metric for a future cryptanalytic computer, and no CVE on this asset describes one. "
        "NIST deprecates these algorithms after 2030 and disallows them after 2035. "
        "Attack Complexity is High because exploitation depends on a capability the attacker does not have. "
        f"{what} The impact metrics are {impact}."
    )
    return vector, reason


def _weak_algorithm(row: dict[str, Any]) -> tuple[str, str] | None:
    if "WEAK_ALGORITHM" not in set(_codes(row)) and not (
        row.get("weak") is True and str(row.get("crypto_strength") or "").lower() == "weak" and not _codes(row)
    ):
        return None
    name = str(row.get("algorithm_name") or row.get("title") or row.get("algorithm") or "").lower()
    if any(tok in name for tok in ("md5", "md4", "md2")):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"
        why = "MD5 collisions are practical, so Attack Complexity is Low. Integrity is High and confidentiality is None: a collision forges, it does not decrypt."
    elif "sha-1" in name or "sha1" in name:
        vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N"
        why = "SHA-1 collisions have been demonstrated and are expensive, so Attack Complexity is High. Integrity is High."
    elif any(tok in name for tok in ("3des", "triple", "sweet32")):
        vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
        why = "A 64-bit block collision (SWEET32) needs a large amount of data on one key, so Attack Complexity is High. Confidentiality is High."
    elif any(tok in name for tok in ("des", "rc4", "rc2", "blowfish")):
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
        why = "This cipher is practical to break, so Attack Complexity is Low. Confidentiality is High."
    else:
        vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N"
        why = "The algorithm is deprecated and the evidence does not show an at-will break, so Attack Complexity is High. Confidentiality is High."
    refused = [cid for cid in _cve_ids(row) if _class_cve(cid)]
    prefix = ""
    if refused:
        prefix = (
            f"{', '.join(refused)} identifies the weakness class. "
            "That identifier is not a CVSS score for this asset, and its published number is not used. "
        )
    return vector, prefix + "No product version on this asset matches a vulnerable release. " + why


def _weak_key(row: dict[str, Any]) -> tuple[str, str] | None:
    if "WEAK_KEY_SIZE" not in set(_codes(row)):
        return None
    bits = _int_or_none(row.get("key_size") or row.get("security_strength_bits"))
    name = str(row.get("algorithm_name") or row.get("title") or "")
    if bits is not None and bits < 1024:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
        why = f"The modulus is {bits} bits, which has been factored in public, so Attack Complexity is Low."
    else:
        vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
        shown = f"{bits} bits" if bits is not None else "below the 2048-bit floor"
        why = f"The key is {shown}. It is not known to be factorable at will, so Attack Complexity is High."
    return vector, (
        f"No CVE is assigned to this key ({name or 'asymmetric key'}). "
        "NIST SP 800-131A requires a 2048-bit modulus. "
        f"{why} Confidentiality and integrity are High."
    )


def _assessments(row: dict[str, Any]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    codes = set(_codes(row))
    for code, item in _CODE_VECTOR.items():
        if code in codes:
            out.append(item)
    algo = _weak_algorithm(row)
    if algo:
        out.append(algo)
    key = _weak_key(row)
    if key:
        out.append(key)
    quantum = _quantum_assessment(row)
    if quantum:
        out.append(quantum)
    if out:
        return out
    for cwe in _cwes(row):
        if cwe in _CWE_VECTOR:
            out.append(_CWE_VECTOR[cwe])
    if out:
        return out
    impact = str(row.get("impact") or "").strip().lower()
    vector = _FALLBACK.get(impact)
    if vector is None:
        return []
    reason = (
        "This finding has no CVE and no weakness class with a reviewed metric assessment. "
        "Attack Vector is assumed Network, Attack Complexity High (the attack was not shown to be at will), "
        "Privileges Required None, User Interaction None, and Scope Unchanged. "
        f"The confidentiality, integrity, and availability metrics follow the scanner severity '{impact}', "
        "which is weaker evidence than a CVE. Those assumptions are part of the vector."
    )
    out.append((vector, reason))
    return out


def _kev(row: dict[str, Any]) -> bool:
    return row.get("known_exploited") is True or str(row.get("known_exploited") or "").lower() == "true"


def _empty(reason: str, collector: Any) -> dict[str, Any]:
    return {
        "applicable": False,
        "score": 0.0,
        "rating": "None",
        "vector": None,
        "version": "3.1",
        "kind": "assessment",
        "publisher": None,
        "cve": None,
        "reason": reason,
        "note": None,
        "exploit_maturity": None,
        "collector_impact": collector if isinstance(collector, str) else None,
    }


def score_finding(scan_type: str, row: dict[str, Any] | None) -> dict[str, Any]:
    """The CVSS view for one finding. ``applicable`` is false for clean inventory."""
    row = row or {}
    collector = row.get("impact")
    if scan_type == "cbom":
        from backend.utilities.cbom_sources.cbom_rows import is_finding
        if not is_finding(row):
            return _empty(
                "CVSS scores a vulnerability. This row is cryptographic inventory with no finding, so there is no score.",
                collector,
            )
    candidates, refused = published_candidates(row)
    chosen = _pick_published(candidates)
    note_bits: list[str] = []
    if refused:
        note_bits.append(
            f"{', '.join(refused)} identifies a weakness class and is not a CVSS score for this asset."
        )
    if row.get("version_guessed_from"):
        note_bits.append(
            "The package version was inferred from a range rather than read from a lockfile, so a published CVSS is not applied to this asset."
        )
    if chosen:
        scored = chosen["scored"]
        maturity = None
        score = float(scored["score"])
        vector = str(scored["vector"])
        if _kev(row):
            rescored = score_vector(str(scored["vector"]), exploit_maturity="H")
            score = float(rescored["score"])
            vector = str(rescored["vector"])
            maturity = "High"
            note_bits.append(
                "This CVE is on the Known Exploited Vulnerabilities list carried with the finding. "
                "Exploit Code Maturity is High. CVSS v3.1 gives that the same weight as an unspecified maturity, so the number does not change."
            )
        publisher = chosen["publisher"]
        if publisher is None and chosen["cve"]:
            note_bits.append(
                "The offline record stores one CVSS v3 vector and does not say whether the CNA, NVD, or CISA ADP produced it."
            )
        return {
            "applicable": True,
            "score": score,
            "rating": rating_of(score),
            "vector": vector,
            "version": "3.1",
            "kind": "published",
            "publisher": publisher,
            "cve": chosen["cve"] or None,
            "reason": None,
            "note": " ".join(note_bits) or None,
            "exploit_maturity": maturity,
            "collector_impact": collector if isinstance(collector, str) else None,
        }
    options = _assessments(row)
    if not options:
        named = _cve_ids(row)
        extra = ""
        if named:
            extra = (
                f" {', '.join(named)} is named here, and the offline knowledge base has no usable CVSS v3 vector for it. "
                "NVD was not queried: this deployment does not use the network."
            )
        return _empty(
            "CVSS is not available. The finding has no published v3 vector and not enough evidence to fill the eight base metrics."
            + extra,
            collector,
        )
    scored_options = []
    for vector, reason in options:
        scored = score_vector(vector)
        scored_options.append((float(scored["score"]), str(scored["vector"]), reason, str(scored["rating"])))
    scored_options.sort(key=lambda item: item[0], reverse=True)
    best = scored_options[0]
    reason = best[2]
    if len(scored_options) > 1:
        others = ", ".join(f"{item[3]} {item[0]:.1f}" for item in scored_options[1:])
        reason = (
            f"{reason} This asset has more than one issue. The score is the highest assessed vector. "
            f"The others assessed lower: {others}."
        )
    unused = [cid for cid in _cve_ids(row) if cid not in refused and chosen is None]
    if unused and not _version_confirmed(row):
        note_bits.append(
            f"{', '.join(unused)} is named on this finding. It is not a confirmed vulnerable version of a product here, so its published score is not used."
        )
    if note_bits:
        reason = " ".join(note_bits) + " " + reason
    score = best[0]
    vector = best[1]
    maturity = None
    if _kev(row):
        rescored = score_vector(vector, exploit_maturity="H")
        score = float(rescored["score"])
        vector = str(rescored["vector"])
        maturity = "High"
        reason += (
            " The finding is marked known-exploited. Exploit Code Maturity High does not change the number, "
            "because the base score already assumes that case."
        )
    return {
        "applicable": True,
        "score": score,
        "rating": rating_of(score),
        "vector": vector,
        "version": "3.1",
        "kind": "assessment",
        "publisher": None,
        "cve": None,
        "reason": reason,
        "note": None,
        "exploit_maturity": maturity,
        "collector_impact": collector if isinstance(collector, str) else None,
    }


def attach_cvss(scan_type: str, source: dict[str, Any] | None, out: dict[str, Any]) -> dict[str, Any]:
    """Write ``cvss``, and replace ``impact`` and ``risk_score`` when the row is a finding."""
    view = score_finding(scan_type, source if isinstance(source, dict) else {})
    out["cvss"] = view
    if view["applicable"]:
        out["impact"] = view["rating"]
        out["risk_score"] = view["score"]
    else:
        out["risk_score"] = 0.0
    return view
