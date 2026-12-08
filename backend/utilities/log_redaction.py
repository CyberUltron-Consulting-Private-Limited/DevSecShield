"""Credential redaction for log records (installed by backend/main.py on the root logger and the security handlers).

The record is formatted first (``record.getMessage()``: %-args, a single dict arg, or a message that is already a
plain string such as an f-string or ``str.format`` result) and the finished text is redacted; ``args`` is then
emptied so no handler formats it again.  Before, the patterns ran over the TEMPLATE: "password ... user_id=%s"
became "password ... user_id=[REDACTED]" while the args stayed, and formatting raised TypeError ("not all
arguments converted") in every handler; under a handler that re-raises logging errors (pytest's) that crashed
the request that logged it.  The filter never raises: whatever fails, the record goes out with a redacted message.
"""
import logging
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

PATTERNS = [
    (re.compile(r'(mongodb://|amqp://|redis://|postgres://|postgresql://)[^\s]+', re.I), r'\1[REDACTED]'),
    (re.compile(r'(api[_-]?key.*?[:=]\s*["\']?)([a-zA-Z0-9]{16,})', re.I), r'\1[REDACTED]'),
    (re.compile(r'(Bearer\s+)([a-zA-Z0-9._~+/=-]+)', re.I), r'\1[REDACTED]'),
    (re.compile(r'(Basic\s+)([A-Za-z0-9+/=]{6,})', re.I), r'\1[REDACTED]'),
    # str(pydantic.ValidationError): "[type=..., input_value={'PAT': ...}, input_type=dict]"
    (re.compile(r'(input_value=).*?(, input_type=)', re.S), r'\1[REDACTED]\2'),
    (re.compile(r'(password.*?[:=]\s*["\']?)([^\s"\']+)', re.I), r'\1[REDACTED]'),
    (re.compile(r'eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*'), '[JWT_REDACTED]'),
    # Spaced Base32 / otpauth TOTP secrets (quoted or unquoted up to delimiter "', }, newline) must run before generic secret.
    (re.compile(r'(\b(?:totp_secret)(?:\\?["\'])?\s*[:=]\s*(?:\\?["\'])?)([^\r\n"\',}\\]+)', re.IGNORECASE), r'\1[REDACTED]'),
    (re.compile(r'(secret.*?[:=]\s*["\']?)([^\s"\',}]{8,})', re.IGNORECASE), r'\1[REDACTED]'),
    (re.compile(r'(\b(?:otp_code|otp_value|otp|mpin)["\']?\s*[:=]\s*["\']?)([^\s"\',}]+)', re.IGNORECASE), r'\1[REDACTED]'),
    (re.compile(r'(\b(?:session_cookie|auth_header_value)["\']?\s*[:=]\s*["\']?)([^\r\n"\']+)', re.IGNORECASE), r'\1[REDACTED]'),
    (re.compile(r'(\b(?:Cookie|Authorization)\s*:\s*)([^\r\n"\'\\}]+)', re.IGNORECASE), r'\1[REDACTED]'),
]

_STORAGE_JSON_KEY_RE = re.compile(
    r'(\b(?:local_storage_json|session_storage_json)(?:\\?["\'])?\s*[:=]\s*)',
    re.IGNORECASE,
)

UNREDACTABLE = "[log message withheld: it could not be redacted]"


def _scan_balanced_braces(text: str, start: int) -> int:
    """Return index just past the matching '}' for text[start] == '{', or end of line if truncated."""
    depth = 0
    in_str: str | None = None
    escaped = False
    n = len(text)
    i = start
    while i < n:
        ch = text[i]
        if in_str is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
        else:
            if ch in ('"', "'"):
                in_str = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return i + 1
        i += 1
    eol = n
    for sep in ("\r", "\n"):
        idx = text.find(sep, start)
        if idx != -1 and idx < eol:
            eol = idx
    return eol


def _scan_quoted_value(text: str, start: int) -> tuple[int, int]:
    """For text[start] in ('"', "'"), return (content_end, next_pos) respecting backslash escapes."""
    quote = text[start]
    n = len(text)
    i = start + 1
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i, i + 1
        if ch in ("\r", "\n"):
            return i, i
        i += 1
    return n, n


def _redact_storage_json(text: str) -> str:
    """Redact local_storage_json / session_storage_json values including nested or escaped braces."""
    if "storage_json" not in text.lower():
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m = _STORAGE_JSON_KEY_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            break
        val_start = m.end()
        out.append(text[pos:val_start])
        if val_start >= n:
            pos = n
            break
        ch = text[val_start]
        if ch == "{":
            end = _scan_balanced_braces(text, val_start)
            out.append("[REDACTED]")
            pos = end
        elif ch in ('"', "'"):
            content_end, next_pos = _scan_quoted_value(text, val_start)
            if content_end > val_start + 1:
                out.append(ch)
                out.append("[REDACTED]")
                if next_pos > content_end:
                    out.append(ch)
            else:
                out.append(text[val_start:next_pos])
            pos = next_pos
        elif text[val_start : val_start + 2] in ('\\"', "\\'"):
            esc_quote = text[val_start : val_start + 2]
            i = val_start + 2
            found = -1
            while i < n:
                if text[i] in ("\r", "\n"):
                    break
                if text[i : i + 2] == esc_quote:
                    bs = 0
                    j = i - 1
                    while j >= val_start + 2 and text[j] == "\\":
                        bs += 1
                        j -= 1
                    if bs % 2 == 0:
                        found = i
                        break
                i += 1
            if found != -1:
                out.append(esc_quote)
                out.append("[REDACTED]")
                out.append(esc_quote)
                pos = found + 2
            else:
                out.append(esc_quote)
                out.append("[REDACTED]")
                pos = i
        else:
            pos = val_start
    return "".join(out)


def redact(text: str) -> str:
    text = _redact_storage_json(text)
    for pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class CredentialRedactionFilter(logging.Filter):
    """Redacts credentials from the formatted message; keeps every record; never raises."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            try:
                message = record.getMessage()
            except Exception:
                # the template and its args do not match (a bug in the caller): keep the template, drop the args
                message = f"{record.msg} [log arguments dropped: they did not match the message]"
            record.msg = redact(str(message))
            record.args = ()
        except Exception:
            record.msg, record.args = UNREDACTABLE, ()
        return True


# ------------------------------------------------------------------------------------------------ structured values
# Issue #88: printing a worker's kwargs (``model_dump()`` of the payload, which includes ``repr=False`` fields) leaked
# an LLM api_key, MCP request headers and repository PATs. ``safe_repr`` is the one way to print such a value: secret
# fields by name, every header value, URL credentials and secret query parameters are replaced, then the text
# patterns above run over the result.
REDACTED = "[REDACTED]"
_SECRET_NAME_PARTS = ("password", "passwd", "secret", "token", "apikey", "authorization", "cookie", "credential",
                      "privatekey", "accesskey", "sessionkey", "signature", "bearer", "passphrase")
_SECRET_NAMES = frozenset({
    "pat", "key", "pwd", "auth_header", "auth_header_value", "proxy_authorization",
    "otp_code", "otp_value", "otp", "code", "pin", "mpin",
    "local_storage_json", "session_storage_json", "session_cookie", "totp_secret",
})
# a name whose last word is one of these (ssh_key, github_pat, sshKey, api-key) is a secret too
_SECRET_LAST_WORDS = frozenset({"pat", "key", "pwd", "pem", "jwt"})
_SECRET_QUERY = frozenset({"key", "apikey", "api_key", "token", "access_token", "auth", "sig", "signature", "secret",
                           "password", "x-amz-signature", "x-amz-credential", "x-amz-security-token", "code",
                           "session", "sessionid", "sid", "jwt", "pat"})
_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s'\"<>]+", re.I)


def _secret_name(name: Any) -> bool:
    text = str(name)
    key = re.sub(r"[^a-z0-9]", "", text.lower())
    if key in {re.sub(r"[^a-z0-9]", "", n) for n in _SECRET_NAMES} or any(p in key for p in _SECRET_NAME_PARTS):
        return True
    words = re.findall(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])", text)
    return bool(words) and words[-1].lower() in _SECRET_LAST_WORDS


def _headers_name(name: Any) -> bool:
    return str(name).lower().replace("-", "_").endswith("headers")


def _clean_url(match: "re.Match[str]") -> str:
    url = match.group(0)
    try:
        parts = urlsplit(url)
        netloc = parts.netloc
        if "@" in netloc:
            netloc = REDACTED + "@" + netloc.rsplit("@", 1)[1]
        return urlunsplit((parts.scheme, netloc, parts.path, _clean_pairs(parts.query),
                           _clean_pairs(parts.fragment)))
    except ValueError:
        return REDACTED


def _clean_pairs(text: str) -> str:
    """A query string or fragment (``#access_token=...``): secret parameters' values replaced."""
    if "=" not in text:
        return text
    pairs = parse_qsl(text, keep_blank_values=True)
    return urlencode([(k, REDACTED if k.lower() in _SECRET_QUERY or _secret_name(k) else v) for k, v in pairs],
                     safe="[]")


def _clean_text(text: str) -> str:
    return _URL.sub(_clean_url, text)


def redact_secrets(value: Any, _depth: int = 0) -> Any:
    """A copy of ``value`` (dicts, lists, tuples, pydantic models) with every secret replaced (see above); the input
    is never modified. Header containers keep their names and lose every value."""
    if _depth > 20:
        return REDACTED
    if hasattr(value, "model_dump") and callable(value.model_dump):
        value = value.model_dump()
    if isinstance(value, dict):
        out: dict = {}
        for k, v in value.items():
            if _secret_name(k):
                out[k] = REDACTED if v not in (None, "") else v
            elif _headers_name(k):
                out[k] = _header_values(v)
            else:
                out[k] = redact_secrets(v, _depth + 1)
        return out
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [redact_secrets(v, _depth + 1) for v in value]
        return type(value)(items) if isinstance(value, (tuple, list)) else items
    if isinstance(value, str):
        return _clean_text(value)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return REDACTED  # raw bytes (a key file, an uploaded body): never printed
    return value


def _header_values(headers: Any) -> Any:
    if isinstance(headers, dict):
        return {k: REDACTED for k in headers}
    if isinstance(headers, (list, tuple)):
        return [(item[0], REDACTED) if isinstance(item, (list, tuple)) and item else REDACTED for item in headers]
    return REDACTED if headers not in (None, "") else headers


def safe_repr(value: Any) -> str:
    """The text to print or log for a kwargs dict / payload model: redacted structurally, then by pattern. Never
    raises (a value that cannot be printed becomes UNREDACTABLE)."""
    try:
        return redact(repr(redact_secrets(value)))
    except Exception:
        return UNREDACTABLE
