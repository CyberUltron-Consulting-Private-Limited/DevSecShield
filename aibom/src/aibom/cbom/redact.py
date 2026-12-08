"""Code windows for CBOM findings, with secrets removed before they leave the scan worker.

A finding row may carry a few lines of the source around the occurrence so the remediation panel can show the
vulnerable code and a concrete fix. Those lines can hold the very secret the finding is about (a hard-coded
key, an IV, a password next to a cipher call), so this module masks them here, in the worker, before the row is
returned, stored in the task backend, copied to Mongo or printed in a PDF:

* PEM blocks (also partial ones) and long base64 runs;
* well-known token formats (AWS keys, GitHub/Slack/Google tokens, JWTs, private-key headers);
* high-entropy strings of 20+ characters;
* a literal assigned to a secret-named variable, keyword or dict key, or passed to a
  cipher / key / MAC constructor, and a high-entropy literal on a line that names a
  key, secret, token or cipher; never a dict key, a module name, an identifier, or an
  algorithm, cipher-list or protocol name ("AES/GCM/NoPadding", "HIGH:!aNULL"), which
  the fix needs and is not secret (staging QA round 4 q2 m-Q2-13, q4 N6);
* on the line of a row that IS secret material (hard-coded key, static IV) every
  literal, and those values wherever the file's windows repeat them.

Bidirectional and zero-width characters are shown as visible escapes (Trojan Source). Windows are capped in
lines and bytes; minified or generated files get no window.
"""

from __future__ import annotations

import io
import math
import re
import tokenize
from pathlib import Path

WINDOW = 3                 # lines before and after the occurrence
MAX_LINE = 240             # characters kept per line (centred on the match for long lines)
MAX_SNIPPET = 2048         # bytes per snippet
SCAN_BUDGET = 1_500_000    # bytes of snippets per scan (the task result must stay far below 16 MB)

_ALGO_WORDS = re.compile(
    r"(aes|des|rsa|dsa|ecdsa|ecdh|ec|sha|md[245]|hmac|pbkdf|bcrypt|scrypt|argon|gcm|cbc|ecb|ctr|cfb|ofb|ccm|"
    r"padding|pkcs|oaep|pss|tls|ssl|ssh|rc[24]|blowfish|chacha|poly1305|x25519|ed25519|curve|secp|prime256|"
    r"brainpool|kyber|mlkem|ml-kem|dilithium|mldsa|ml-dsa|sphincs|falcon|camellia|seed|sm[234]|gost|idea|"
    r"whirlpool|ripemd|blake|keccak|sha3|crc|nopadding|with|none|jwt|hs256|rs256|es256|ps256)", re.I)
_ALGO_LITERAL = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/_\-.+]{0,48}$")
_SECRETY = re.compile(
    r"(key|secret|passw|pwd|token|credential|private|\biv\b|_iv\b|\biv_|nonce|salt|seed|apikey|api_key|auth|"
    r"bearer|cipher|aes\.new|des\.new|createcipher|secretkeyspec|ivparameterspec|gcmparameterspec|\.init\(|"
    r"newcipher|getinstance)", re.I)
# a backslash is only ever an escape pair here, so a run of backslashes has one parse (no exponential backtracking)
# The string prefix (b"", rb"", f"") needs a word boundary; an unprefixed literal
# does not (``f("sha512", b"…")``: a required boundary made the match start at the
# closing quote of "sha512" and leave b"…" unmasked).
_LITERAL = re.compile(
    r"""(?P<prefix>(?:\b[bBrRuUfF]{1,2})?)(?P<q>["'`])"""
    r"""(?P<body>(?:\\.|(?!(?P=q))[^\\]){0,4096}?)(?P=q)"""
)
_TOKENS = [
    re.compile(r"\b(AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}"),
]
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_ENTROPY_CAND = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")
_PEM_BEGIN = re.compile(r"-----BEGIN [A-Z0-9 ]+-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]+-----")
_INVISIBLE = re.compile("[‪-‮⁦-⁩​-‏  ﻿­]")
_GENERATED = re.compile(r"(\.min\.(js|css)$|_pb2\.py$|\.pb\.go$|\.g\.dart$|(^|/)(third_party|Pods|vendor|"
                        r"node_modules|dist|build)/|\.bundle\.js$|-bundle\.js$)", re.I)


def _entropy(text: str) -> float:
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _mask(n: int) -> str:
    return f"<redacted:{n}>"


_ALGO_VOCAB = frozenset("""
aes des ede tdes triple rsa dsa ecdsa ecdh ecdhe dhe ec dh sha md hmac pbkdf kdf bcrypt scrypt argon id gcm cbc ecb ctr
cfb ofb ccm xts siv padding pkcs oaep pss mgf tls ssl ssh rc arc arcfour four blowfish chacha poly x ed curve secp sect
prime brainpool p r v k t kyber ml kem dilithium sphincs falcon slh camellia seed sm gost idea whirlpool ripemd blake keccak
shake crc no with and none jwt hs rs es ps aead hkdf nist aesgcm aescbc cast null anon export rsassa rsaes v1 cmac gmac
salsa xchacha xsalsa nacl box sign hash digest cipher shared key mlkem mldsa slhdsa fndsa hqc""".split())
_TOKEN = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def _is_algorithm_literal(body: str) -> bool:
    """True for an algorithm / transformation name ("AES/GCM/NoPadding", "PBKDF2WithHmacSHA256", "des-ede3-cbc",
    "secp256r1"): every alphabetic word in it is crypto vocabulary. A key such as "supersecretkey16" is not."""
    if not _ALGO_LITERAL.match(body):
        return False
    words = [w.lower() for w in _TOKEN.findall(body) if not w.isdigit()]
    return bool(words) and all(w in _ALGO_VOCAB for w in words)


# Which literals are masked (staging QA round 4 q2 m-Q2-13 and q4 N6, review
# 6235148256): on a line that names a secret, a key, a credential, a cipher or a key
# sink, every value of 6+ characters is masked, as before; only literals in a position
# that holds no value stay readable: a dict key or subscript that is an identifier
# ("verify_signature"), a module name ("jsonwebtoken"), an environment variable's name,
# an algorithm name or a cipher / protocol list ("ECDHE-RSA-AES128-GCM-SHA256:!aNULL")
# that is not assigned to a secret name. A secret name wins over any suffix
# ("password_header"). Anywhere, also on other lines: known token formats, URL userinfo
# ("user:pass@"), webhook secrets, connection-string passwords, command-line passwords
# and password-like or high-entropy values are masked.
_SECRET_WORDS = frozenset({
    "secret", "secrets", "password", "passwords", "passwd", "pwd", "pass",
    "passphrase", "token", "tokens", "apikey", "key", "keys", "iv", "nonce", "salt",
    "seed", "credential", "credentials", "creds", "auth", "authorization", "bearer",
    "cookie", "cookies", "session", "sessionid", "private", "privkey", "privatekey",
    "hmac", "signer", "signing", "sig", "otp", "pin",
})
_ASSIGNED_TO = re.compile(
    r"""["'`]?(?P<name>[A-Za-z_$][\w$.\-]*)["'`]?\s*\]?\s*"""
    r"""(?::=|=>|=|:)\s*(?:b|r|f|br|rb)?$"""
)
# lines that hand a value to a key, a credential or a signature
_SINK = re.compile(
    r"(aes\.new|des3?\.new|arc4\.new|chacha20(_poly1305)?\.new|salsa20\.new|blowfish\.new|"
    r"hmac\.new|hmac\.New|createcipheriv|createdecipheriv|createcipher|createdecipher|"
    r"createhmac|createsecretkey|secretkeyspec|ivparameterspec|gcmparameterspec|pbekeyspec|"
    r"fernet|\bmodes\.\w+\(|newcipher|jwt\.(?:encode|sign|verify|decode)|jws\.sign|"
    r"\bgetenv\b|\benviron\b|\bauth\s*=|buffer\.from|\.encode\(\)|\blogin\b|\bsignin\b|"
    r"\bauthenticate\b|\bconnect\b|\bequals\()", re.I)
_MODULE_ARG = re.compile(
    r"((?<![.\w])(?:require|import|from)|\bimport_module|\b__import__)\s*\(?\s*$"
)
_ENV_NAME_ARG = re.compile(
    r"(\bgetenv|\benviron(?:\.get)?|\bprocess\.env)\s*[\(\[]\s*$"
)
_CIPHER_KEYWORDS = re.compile(
    r"^[!+\-@]?(high|medium|low|default|all|complementofdefault|complementofall|[ae]?null|"
    r"export\d*|strength|k?e?edh|k?e?ecdh|k?rsa|k?dhe?|ecdsa|psk|srp|dss|anull|enull|"
    r"tlsv1(\.[0-3])?|sslv[23]|tls1_[0-3]|seclevel=\d)$", re.I)
_IDENT = re.compile(r"^[A-Za-z_$][\w$.\-]*$")
_DECLARED = re.compile(
    r"\b(?:func|def|class|interface|struct|type|fn|function|enum|record)\s+$"
)
# user:pass@ in a URL (also "redis://:pass@" and an f-string's "{user}:pass@")
_USERINFO = re.compile(r"(?P<head>[A-Za-z][\w+.\-]*://[^\s/@\"'`:]*:)(?P<secret>[^\s@/\"'`]+)(?=@)")
_WEBHOOK = re.compile(
    r"(?P<head>hooks\.slack\.com/(?:services|workflows|triggers)/(?:[^/\s\"'`]+/){1,3}"
    r"|discord(?:app)?\.com/api/webhooks/\d+/"
    r"|webhook\.office\.com/webhookb2/[^\s\"'`]*?/IncomingWebhook/[^/\s\"'`]+/"
    r"|outlook\.office(?:365)?\.com/webhook/[^\s\"'`]*?/IncomingWebhook/[^/\s\"'`]+/)"
    r"(?P<secret>[^/\s\"'`?#]+)", re.I)
# a connection string's password ("...;Password=...;", "AccountKey=...")
_CONN_SECRET = re.compile(
    r"(?P<head>(?:(?<=[;\"'`])|^)\s*(?:password|pwd|accountkey|sharedaccesskey|"
    r"sharedsecret)=)(?P<secret>[^;\s\"'`]+)", re.I)
_CLI_SECRET = re.compile(
    r"(?P<head>(?:^|\s)(?:-k|-K|-pass\s+pass:|-passin\s+pass:|-passout\s+pass:"
    r"|--password[= ]"
    r"|--passphrase[= ]|--token[= ]|--api-key[= ])\s*)(?P<secret>[^\s\"'`]+)")
_CLI_USER = re.compile(
    r"""(?P<head>["'](?:-u|--user)["']\s*,\s*["'][^"':]*:)(?P<secret>[^"']+)"""
)


def _name_words(name: str) -> list[str]:
    parts = re.split(r"[^A-Za-z0-9]+", name)
    words: list[str] = []
    for part in parts:
        words += [w.lower() for w in _TOKEN.findall(part) if not w.isdigit()]
    joined = "".join(words)
    return words + ([joined] if joined else [])


def is_secret_name(name: str) -> bool:
    """A name that holds a secret: one of its words (camelCase, snake_case, kebab-case)
    is a secret word ("password_header", "clientSecret", "X-Api-Key", "SECRET_KEY"); a
    suffix such as "_header" or "_store" does not make it harmless."""
    words = _name_words(name)
    if any(w in _SECRET_WORDS for w in words):
        return True
    pairs = {"apikey", "accesskey", "secretkey", "privatekey"}
    return any(a + b in pairs for a, b in zip(words, words[1:], strict=False))


def _is_algorithm_list(body: str) -> bool:
    """An OpenSSL cipher string or a protocol list
    ("ECDHE-RSA-AES128-GCM-SHA256:!aNULL", "TLSv1.2 TLSv1.3"): a configuration value."""
    parts = [p for p in re.split(r"[:,;\s]+", body.strip()) if p]
    if len(parts) < 2 and not (parts and _CIPHER_KEYWORDS.match(parts[0])):
        return False
    return all(
        _CIPHER_KEYWORDS.match(p) or _is_algorithm_literal(p.lstrip("!+-@"))
        for p in parts
    )


def _word_like(tok: str) -> bool:
    """An identifier made of words ("test_decode_with_algorithm_none",
    "RemovedInPyjwt3Warning", "ed25519PrivateKeyToCurve25519"), not a random string:
    at least two words of three letters or more, no fewer than the short pieces, and
    digits in at most half of it."""
    if not re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$.\-]*", tok):
        return False
    words = [w for w in _TOKEN.findall(tok) if not w.isdigit()]
    long = sum(1 for w in words if len(w) >= 3)
    digits = sum(ch.isdigit() for ch in tok)
    return long >= 2 and long >= len(words) - long and digits * 2 <= len(tok)


def _password_like(body: str) -> bool:
    """A value shaped like a password: no spaces, lower and upper case letters and
    digits, and a symbol or ten characters or more ("Summer2024!", "hunter2-Sup3r",
    "Qm4vT8zLx2"); never an identifier made of words."""
    if len(body) < 8 or len(body) > 128 or re.search(r"\s", body):
        return False
    if not re.search(r"[^A-Za-z0-9]", body) and _word_like(body):
        return False
    classes = [re.search(r"[a-z]", body), re.search(r"[A-Z]", body),
               re.search(r"\d", body)]
    if not all(classes):
        return False
    return bool(re.search(r"[^A-Za-z0-9]", body)) or len(body) >= 10


def _looks_secret(body: str) -> bool:
    """A value that looks like key material: a known token, a long base64 / hex run, a
    high-entropy string of letters and digits, or a password-shaped value."""
    if any(rx.search(body) for rx in _TOKENS) or _PEM_BEGIN.search(body):
        return True
    if _password_like(body) and "://" not in body and not _is_algorithm_list(body):
        return True
    if re.fullmatch(r"[0-9a-fA-F]{16,}", body) and re.search(r"\d", body):
        return True
    if len(body) < 16 or re.search(r"\s", body) or "://" in body or _word_like(body):
        return False
    if re.search(r"\.[A-Za-z]{2,5}$", body) and not _B64_RUN.fullmatch(body):
        return False  # a file name ("jwk_ec_pub_P-256.json")
    if _B64_RUN.fullmatch(body):
        return True
    mixed = bool(re.search(r"\d", body) and re.search(r"[A-Za-z]", body))
    path_like = "/" in body and not _B64_RUN.search(body)
    return mixed and _entropy(body) >= 3.5 and not path_like


def _assigned_name(line: str, start: int) -> str | None:
    m = _ASSIGNED_TO.search(line[:start])
    return m.group("name").rsplit(".", 1)[-1] if m else None


def _value_free(line: str, m: re.Match) -> bool:
    """A literal in a position that holds no value: a dict key or subscript that is an
    identifier, a module name, an environment variable's name."""
    body = m.group("body")
    before, after = line[:m.start()], line[m.end():]
    if not _IDENT.match(body):
        return False
    if _MODULE_ARG.search(before) or _ENV_NAME_ARG.search(before):
        return True
    # {"verify_signature": ...}, never `case "…":` and never the end of a statement
    if (re.match(r"\s*:(?!:|=)\s*\S", after)
            and not re.search(r"(\?|\bcase)\s*$", before)
            and not re.match(r"\s*:\s*(//|#|$)", after)):
        return True
    # options["verify_signature"]
    return before.rstrip().endswith("[") and bool(re.match(r"\s*\]", after))


def _keep_literal(line: str, m: re.Match) -> bool:
    """A literal never masked: a value-free position, or an algorithm name or cipher /
    protocol list that is not assigned to a secret name."""
    if _value_free(line, m):
        return True
    body = m.group("body")
    if _is_algorithm_literal(body) or _is_algorithm_list(body):
        name = _assigned_name(line, m.start())
        return not (name and is_secret_name(name))
    return False


def _secretish(line: str) -> bool:
    """The line names a secret, a key, a credential or a cipher, or hands a value to a
    key sink. Module names and identifier dict keys that are no secret name do not count
    ("jsonwebtoken")."""
    probe = _LITERAL.sub(
        lambda m: (" " if _value_free(line, m) and not is_secret_name(m.group("body"))
                   else m.group(0)), line)
    return bool(_SECRETY.search(probe) or _SINK.search(probe))


def statement_values(lines: list[str], line_no: int, *, limit: int = 20) -> set[str]:
    """The values of the statement starting on 1-based ``line_no``, continuation lines
    included (``KEY = (b"..." b"...")``): a hard-coded key split over several lines."""
    out: set[str] = set()
    depth = 0
    for n in range(line_no - 1, min(len(lines), line_no - 1 + limit)):
        line = lines[n]
        out |= literal_bodies(line)
        code = _LITERAL.sub('""', line)
        depth += sum(code.count(c) for c in "([{") - sum(code.count(c) for c in ")]}")
        if depth <= 0 and not code.rstrip().endswith(("\\", ",", "+", "=")):
            break
    return out


def literal_bodies(line: str, *, min_len: int = 4) -> set[str]:
    """The values on ``line`` (not dict keys, module names or algorithm names): what a
    hard-coded key / IV statement holds, masked wherever the file repeats it."""
    out: set[str] = set()
    for m in _LITERAL.finditer(line):
        body = m.group("body")
        if len(body) >= min_len and not _keep_literal(line, m):
            out.add(body)
    return out


def _mask_groups(rx: re.Pattern, text: str) -> tuple[str, int]:
    return rx.subn(lambda m: m.group("head") + _mask(len(m.group("secret"))), text)


def redact_line(
    line: str, strict: bool = False, secrets: frozenset[str] | set[str] = frozenset()
) -> tuple[str, int]:
    """Masked line and the number of masks applied. ``strict`` (a line of a hard-coded
    key / IV row's window) masks every value of 4+ characters; ``secrets`` are values
    masked wherever they appear."""
    hits = 0
    secretish = strict or _secretish(line)

    def lit(m: re.Match) -> str:
        nonlocal hits
        body = m.group("body")
        if not body:
            return m.group(0)
        if body in secrets:
            hide = True
        elif len(body) < (4 if strict else 6) or _keep_literal(line, m):
            hide = False
        elif secretish:
            hide = True
        else:
            name = _assigned_name(line, m.start())
            hide = bool(name and is_secret_name(name)) or _looks_secret(body)
        if not hide:
            return m.group(0)
        hits += 1
        return f"{m.group('prefix')}{m.group('q')}{_mask(len(body))}{m.group('q')}"

    out = line
    # inside any text, literals included: URL userinfo, webhook secrets, connection
    # strings and command-line passwords
    for rx in (_USERINFO, _WEBHOOK, _CONN_SECRET, _CLI_SECRET, _CLI_USER):
        out, k = _mask_groups(rx, out)
        hits += k
    line = out
    out = _LITERAL.sub(lit, out)
    if strict:  # hex byte arrays / numeric key tables
        out, k = re.subn(
            r"(0x[0-9a-fA-F]{2}\s*,\s*){8,}0x[0-9a-fA-F]{2}",
            lambda m: _mask(len(m.group(0))),
            out,
        )
        hits += k
    for rx in _TOKENS:
        out, k = rx.subn(lambda m: _mask(len(m.group(0))), out)
        hits += k

    def ent(m: re.Match) -> str:
        nonlocal hits
        tok = m.group(0)
        if re.fullmatch(r"[0-9a-fA-F]{20,}", tok) and re.search(r"\d", tok) and not (
                re.search(r"(https?|ftp)://\S*$", out[:m.start()])):
            hits += 1
            return _mask(len(tok))  # a hex key, also when its letters read as words
        if (
            "redacted" in tok
            or _is_algorithm_literal(tok)
            or not re.search(r"\d", tok)
            or _word_like(tok)
        ):
            return tok
        if re.search(r"(https?|ftp)://\S*$", out[:m.start()]):  # part of a URL
            return tok
        if "/" in tok and not _B64_RUN.fullmatch(tok):  # a path ("org/v1/tag2")
            return tok
        if _DECLARED.search(out[:m.start()]):  # a name being declared
            return tok
        if _B64_RUN.fullmatch(tok) or _entropy(tok) >= 3.6:
            hits += 1
            return _mask(len(tok))
        return tok

    out = _ENTROPY_CAND.sub(ent, out)
    out = _INVISIBLE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", out)
    return out, hits


def _clip(line: str, needle_col: int | None) -> str:
    end = "\r" if line.endswith("\r") else ""
    body = line[:-1] if end else line
    if len(body) <= MAX_LINE:
        return line
    col = needle_col if needle_col is not None else 0
    start = max(0, col - MAX_LINE // 2)
    return ("…" if start else "") + body[start:start + MAX_LINE] + "…" + end


def code_window(text: str, line_no: int, *, strict: bool = False, needle: str | None = None,
                window: int = WINDOW,
                secrets: frozenset[str] | set[str] = frozenset()) -> dict | None:
    """Redacted window around 1-based ``line_no``: ``{snippet, snippet_start,
    redactions}`` or None. ``strict``: the row is a hard-coded key / IV, so every value
    in the window is masked (a key literal can span several lines); ``secrets``: values
    masked wherever they appear (the file's hard-coded keys)."""
    lines = text.split("\n")
    if len(lines) > 1 and lines[-1] == "":
        lines.pop()  # the final newline does not start another line
    if not 1 <= line_no <= len(lines):
        return None
    lo, hi = max(1, line_no - window), min(len(lines), line_no + window)
    col = None
    if needle:
        target = lines[line_no - 1].lower()
        pos = target.find(needle.lower())
        col = pos if pos >= 0 else None
    out_lines, total = [], 0
    pem = False
    if strict:
        secrets = set(secrets) | statement_values(lines, line_no)
    for n in range(lo, hi + 1):
        raw = lines[n - 1]
        if _PEM_BEGIN.search(raw):
            pem = True
            out_lines.append(_PEM_BEGIN.search(raw).group(0) + "  <redacted PEM body>")
            total += 1
            if _PEM_END.search(raw):
                pem = False
            continue
        if pem:
            if _PEM_END.search(raw):
                pem = False
                out_lines.append(_PEM_END.search(raw).group(0))
            continue
        masked, k = redact_line(
            _clip(raw, col if n == line_no else None),
            strict=strict,
            secrets=secrets,
        )
        total += k
        out_lines.append(masked)
    snippet = "\n".join(out_lines)
    if len(snippet.encode()) > MAX_SNIPPET:
        snippet = snippet.encode()[:MAX_SNIPPET].decode(errors="ignore") + "\n…"
    return {"snippet": snippet, "snippet_start": lo, "redactions": total}


def source_encoding(text: str) -> str:
    """The PEP 263 source encoding of a Python file, from its lines 1 - 2.

    ``utf-8`` when it declares none (as CPython does); ``invalid`` for a declaration
    CPython rejects. Stored with the finding, so the AI fix validator knows the file's
    real cookie even when the code window starts below line 2.
    """
    # lines as CPython's tokenizer splits them: \r\n, a bare \r and \n all end a line
    head = "\n".join(re.split(r"\r\n|\r|\n", text, maxsplit=2)[:2]) + "\n"
    try:
        readline = io.BytesIO(head.encode("utf-8", "replace")).readline
        enc, _ = tokenize.detect_encoding(readline)
    except SyntaxError:
        return "invalid"
    return enc.lower()


def _is_python(row: dict, rel: str) -> bool:
    lang = str(row.get("language") or "").lower()
    return lang in ("python", "py") or rel.lower().endswith((".py", ".pyw"))


def is_generated(rel: str, text: str) -> bool:
    if _GENERATED.search(rel):
        return True
    lines = text.split("\n")
    longest = max((len(x) for x in lines[:200]), default=0)
    return longest > 2000 or (len(text) > 50_000 and len(lines) < 20)


_STRICT_CODES = frozenset({"HARDCODED_KEY", "STATIC_IV", "REUSED_NONCE", "STATIC_SALT"})
_STRICT_KINDS = frozenset(
    {"key", "secret-key", "iv", "initialization-vector", "nonce", "salt", "seed"}
)


def attach_snippets(rows: list[dict], root: Path) -> dict[str, int]:
    """Fill ``snippet`` / ``snippet_start`` on code-scan rows that know their file and line. Reads only files that
    resolve inside ``root``; never copies private-key material; stops at the per-scan budget."""
    from aibom.cbom.occurrences import read_text, safe_file

    stats = {"snippets": 0, "skipped_generated": 0, "skipped_material": 0, "skipped_budget": 0, "redactions": 0}
    cache: dict[str, str | None] = {}
    used = 0
    # A file holding a hard-coded salt / IV / nonce / key: the values on those rows' own
    # lines are masked in every code window of that file, so the literal does not
    # reappear in the window of the KDF or cipher row it feeds (only those values: the
    # rest of the file stays readable, staging QA round 4 q2 m-Q2-13)
    strict_rows = [
        row
        for row in rows
        if set(row.get("finding_codes") or []) & _STRICT_CODES
        or str(row.get("material_kind") or "").lower() in _STRICT_KINDS
    ]
    file_secrets: dict[str, set[str]] = {}
    for row in strict_rows:
        rel = re.sub(r":\d+$", "", str(row.get("location") or ""))
        line = row.get("line")
        if not rel or not line:
            continue
        if rel not in cache:
            path = safe_file(root, rel)
            cache[rel] = read_text(path) if path else None
        text = cache[rel]
        file_lines = text.split("\n") if text else []
        if 1 <= int(line) <= len(file_lines):
            found = statement_values(file_lines, int(line))
            file_secrets.setdefault(rel, set()).update(found)
    for row in rows:
        line = row.get("line")
        rel = str(row.get("location") or "")
        rel = re.sub(r":\d+$", "", rel)
        if not line or not rel:
            continue
        codes = set(row.get("finding_codes") or [])
        kind = str(row.get("material_kind") or "").lower()
        in_source = bool(row.get("language")) and row.get("language") not in ("pem", "text", "unknown")
        if row.get("asset_type") in ("certificate",) or kind in ("private-key", "private_key", "key-pair",
                                                                  "keystore", "pkcs12") or (
                kind == "secret-key" and not in_source):
            # key files are never copied; a key literal inside source code gets a strictly redacted window below
            row["snippet_note"] = "Key or certificate material is not copied into findings."
            stats["skipped_material"] += 1
            continue
        if rel not in cache:
            path = safe_file(root, rel)
            cache[rel] = read_text(path) if path else None
        text = cache[rel]
        if text is None:
            continue
        if is_generated(rel, text):
            row["snippet_note"] = "Generated or minified file: no code window."
            stats["skipped_generated"] += 1
            continue
        strict = bool(codes & _STRICT_CODES) or kind in _STRICT_KINDS
        needle = re.split(r"[\s(@-]", str(row.get("title") or ""), maxsplit=1)[0] or None
        win = code_window(text, int(line), strict=strict, needle=needle,
                          secrets=frozenset(file_secrets.get(rel, ())))
        if not win:
            continue
        size = len(win["snippet"].encode())
        if used + size > SCAN_BUDGET:
            row["snippet_note"] = "Snippet budget for this scan reached."
            stats["skipped_budget"] += 1
            continue
        used += size
        row["snippet"] = win["snippet"]
        row["snippet_start"] = win["snippet_start"]
        row["snippet_redactions"] = win["redactions"]
        if _is_python(row, rel):
            row["source_encoding"] = source_encoding(text)
        stats["snippets"] += 1
        stats["redactions"] += win["redactions"]
    return stats


__all__ = ["attach_snippets", "code_window", "literal_bodies", "redact_line",
           "is_generated", "source_encoding",
           "SCAN_BUDGET"]
