"""Staging QA round 4, lane q2 (D3 code CBOM): the engine's fixes, on the reviewer's
jwtapp input.

* m-Q2-13 / q4 N6: the redactor masks only what looks like a secret; dict keys
  ("verify_signature"), module names ("jsonwebtoken"), package.json keys and values,
  test names, URLs and cipher / protocol lists stay readable, so the High JWT finding's
  own evidence can be read. Real secrets are still masked.
* m4-7: an unsigned JWT is CWE-347 with a JWT-specific fix.
* m4-8: jsonwebtoken's ``jwt.decode(token)`` whose claims are used is an unverified
  token.
* m4-9: a vulnerable library's CVEs are its advisories' own ids; its fix text says
  "upgrade" only when every advisory has a fixed release.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from aibom.cbom.redact import code_window, redact_line
from aibom.integrations.cbom_devsecshield import scan_crypto_to_devsecshield

AUTH_PY = '''import jwt

SECRET = "change-me"

def current_user(token):
    # BUG: signature never checked, claims trusted
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims["sub"]

def issue_unsigned(payload):
    return jwt.encode(payload, None, algorithm="none")

def legacy_decode(token):
    data = jwt.decode(token, SECRET, algorithms=["HS256", "none"])
    return data["role"]
'''
AUTH_JS = """const jwt = require('jsonwebtoken');
function check(token) {
  // accepts alg none
  return jwt.verify(token, '', { algorithms: ['none'] });
}
function whoami(token) {
  const claims = jwt.decode(token); // not verified
  return claims.user;
}
module.exports = { check, whoami };
"""
PACKAGE_JSON = (
    '{"name":"qa4-q2-jwtapp","version":"1.0.0",'
    '"dependencies":{"jsonwebtoken":"8.5.1"}}\n'
)


def _app(root: Path) -> Path:
    (root / "api").mkdir()
    (root / "web").mkdir()
    (root / "api" / "auth.py").write_text(AUTH_PY)
    (root / "web" / "auth.js").write_text(AUTH_JS)
    (root / "package.json").write_text(PACKAGE_JSON)
    (root / "requirements.txt").write_text("PyJWT==2.8.0\n")
    return root


# ------------------------------------------------------------------- m-Q2-13 / q4 N6
@pytest.mark.parametrize("line", [
    'claims = jwt.decode(token, options={"verify_signature": False})',
    'assert not jws.options["verify_signature"]',
    "const jwt = require('jsonwebtoken');",
    "return jwt.verify(token, '', { algorithms: ['none'] });",
    PACKAGE_JSON.strip(),
    "def test_decode_with_non_mapping_payload_throws_exception2(",
    "with pytest.warns(RemovedInPyjwt3Warning) as record:",
    "# Based on https://github.com/jpadilla/pyjwt/blob/"
    "2b1c7e3c0a1f4f6b8d9e2f1a3c5d7e9f0a1b2c3d/tests/test_api_jws.py#L40",
    "    ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA:DES-CBC3-SHA:!aNULL:!MD5';",
    '    ssl_ciphers "HIGH:!aNULL:!MD5";',
    '    ssl_protocols "TLSv1.2 TLSv1.3";',
    'with pytest.raises(DecodeError, match="Signature verification failed"):',
    'payload = {"sub": "1234567890", "name": "John Doe", "iat": 1516239022}',
])
def test_m_q2_13_non_secrets_stay_readable(line: str) -> None:
    masked, hits = redact_line(line)
    assert (masked, hits) == (line, 0)


@pytest.mark.parametrize(("line", "secret"), [
    (
        'key = b"0123456789abcdef"; c = Cipher.getInstance("AES/CBC/PKCS5Padding")',
        "0123456789abcdef",
    ),
    ("aws = 'AKIAABCDEFGHIJKLMNOP'", "AKIAABCDEFGHIJKLMNOP"),
    ("PASSWORD = 'hunter2hunter2'", "hunter2hunter2"),
    ('secret = "my-super-secret"', "my-super-secret"),
    (
        'c = Cipher(algorithms.AES(KEY), modes.CBC(b"1234567890abcdef"))',
        "1234567890abcdef",
    ),
    (
        'cfg = {"api_key": "a8f5f167f44f4964e6c998dee827110c"}',
        "a8f5f167f44f4964e6c998dee827110c",
    ),
    ('{"password": "Tr0ub4dor&3xyz"}', "Tr0ub4dor&3xyz"),
    (
        'headers = {"Authorization": "Bearer ghp_abcdefghijklmnopqrstuvwxyz012345678"}',
        "ghp_abcdef",
    ),
])
def test_m_q2_13_secrets_are_still_masked(line: str, secret: str) -> None:
    masked, hits = redact_line(line)
    assert secret not in masked and hits >= 1


def test_m_q2_13_a_hard_coded_key_is_masked_where_the_window_repeats_it() -> None:
    from aibom.cbom.redact import statement_values

    lines = ['KEY = "notrandombutsecret"', 'print("hello world, readable")',
             'use(KEY, "notrandombutsecret")']
    text = "\n".join(lines) + "\n"
    # the key row's own window is strict; another row's window in the file masks the
    # key's value only
    assert "notrandombutsecret" not in code_window(text, 1, strict=True)["snippet"]
    win = code_window(text, 3, secrets=frozenset(statement_values(lines, 1)))
    assert "notrandombutsecret" not in win["snippet"]
    assert "hello world, readable" in win["snippet"]


def test_m_q2_13_the_high_jwt_finding_evidence_is_readable(tmp_path: Path) -> None:
    out = scan_crypto_to_devsecshield(_app(tmp_path))
    rows = {(r["location"], r["title"]): r for r in out["results"]}
    py = rows[("api/auth.py", "JWT-none")]
    assert '{"verify_signature": False}' in py["snippet"]
    js = rows[("web/auth.js", "JWT-none")]
    assert "require('jsonwebtoken')" in js["snippet"]
    assert "algorithms: ['none']" in js["snippet"]
    lib = next(r for r in out["results"] if r["title"].startswith("jsonwebtoken@"))
    assert lib["snippet"] == PACKAGE_JSON.strip()


# ------------------------------------------------------------------------------ m4-7
def test_m4_7_jwt_none_is_cwe_347_with_a_jwt_fix(tmp_path: Path) -> None:
    out = scan_crypto_to_devsecshield(_app(tmp_path))
    jwt_rows = [r for r in out["results"] if r["title"] == "JWT-none"]
    assert len(jwt_rows) == 2
    for row in jwt_rows:
        assert row["cwe"] == ["CWE-347"], row["cwe"]
        assert "signature" in row["suggested_fix"]
        assert "SHA-256/SHA-3" not in row["suggested_fix"]
    from aibom.cbom import crypto_kb

    [entry] = crypto_kb.render("code", ["WEAK_ALGORITHM"], title="JWT-none")
    assert [c["id"] for c in entry["cwe"]] == ["CWE-347"]
    [md5] = crypto_kb.render("code", ["WEAK_ALGORITHM"], title="MD5")
    # other weak algorithms keep theirs
    assert [c["id"] for c in md5["cwe"]] == ["CWE-327", "CWE-328"]


# ------------------------------------------------------------------------------ m4-8
def test_m4_8_node_jwt_decode_with_claims_used_is_unverified(tmp_path: Path) -> None:
    (tmp_path / "who.js").write_text(
        "const jsonwebtoken = require('jsonwebtoken');\n"
        "function whoami(token) {\n"
        "  const claims = jsonwebtoken.decode(token);\n"
        "  return claims.sub;\n"
        "}\n")
    rows = scan_crypto_to_devsecshield(tmp_path)["results"]
    found = [(r["title"], r["line"]) for r in rows if r["title"] == "JWT-none"]
    assert found == [("JWT-none", 3)]


@pytest.mark.parametrize("body", [
    # a header peek for the key lookup
    "  const kid = jwt.decode(token, { complete: true }).header.kid;\n  return kid;\n",
    "  const peek = jwt.decode(token, { complete: true });\n"
    "  return keys[peek.header.kid];\n",
    # verified in the same block
    "  const claims = jwt.decode(token);\n"
    "  jwt.verify(token, key, { algorithms: ['RS256'] });\n"
    "  return claims.sub;\n",
    # decoded, never used
    "  jwt.decode(token);\n  return null;\n",
])
def test_m4_8_negative_twins(tmp_path: Path, body: str) -> None:
    (tmp_path / "who.js").write_text(
        f"const jwt = require('jsonwebtoken');\nfunction f(token) {{\n{body}}}\n"
    )
    rows = scan_crypto_to_devsecshield(tmp_path)["results"]
    assert not [r for r in rows if r["title"] == "JWT-none"]


# ------------------------------------------------------------------------------ m4-9
def test_m4_9_library_cves_are_advisory_ids_and_the_fix_matches(tmp_path: Path) -> None:
    out = scan_crypto_to_devsecshield(_app(tmp_path))
    libs = {
        r["title"]: r
        for r in out["results"]
        if "VULNERABLE_CRYPTO_LIBRARY" in (r.get("finding_codes") or [])
    }
    pyjwt = libs["pyjwt@2.8.0"]
    assert set(pyjwt["cves"]) <= set(pyjwt["advisory_ids"])
    # named in an advisory's summary only
    assert "CVE-2022-29217" in pyjwt["description"]
    assert "CVE-2022-29217" not in pyjwt["cves"]
    assert "fixed_version" not in pyjwt and "no fixed release" in pyjwt["suggested_fix"]
    assert "no fixed release" in pyjwt["description"]
    jsonwebtoken = libs["jsonwebtoken@8.5.1"]
    assert jsonwebtoken["fixed_version"] == "9.0.0"
    assert jsonwebtoken["suggested_fix"] == (
        "Upgrade jsonwebtoken to 9.0.0 or later (fixes every listed advisory)."
    )
    assert "Upgrade to 9.0.0 or later" in jsonwebtoken["description"]
    assert sorted(jsonwebtoken["cves"]) == sorted(jsonwebtoken["advisory_ids"])
