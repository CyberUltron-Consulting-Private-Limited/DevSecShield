"""Scanner: hardcoded secrets (API keys / tokens) in source.

Detects common credential patterns — provider API keys (``sk-``, ``sk-ant-``,
``hf_``), AWS access-key IDs (``AKIA…``), and generic high-entropy
``NAME = "value"`` assignments where NAME hints at a credential — and emits one
:class:`SecretComponent` per UNIQUE secret value plus a ``HARDCODED_SECRET``
flag (SARIF ``error`` level = High impact downstream).

Dedup is by the secret VALUE, so a key matched by several patterns (e.g. an
``sk-…`` literal assigned to ``OPENAI_API_KEY``, which both the explicit and the
generic rule hit) is reported exactly once.

Lanes (``aibom/contract/lanes``): scanners EMIT components + flags, never score.
"""

from __future__ import annotations

import hashlib
import math
import re
from pathlib import Path

from aibom.model.component import SecretComponent
from aibom.scan.registry import ScanContext, Scanner, register
from aibom.scan.safe_files import read_text, walk_files

_SRC_EXT = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".env",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".txt",
        ".sh",
        ".bash",
        ".cfg",
        ".ini",
        ".go",
        ".rb",
        ".java",
    }
)
_IGNORE_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".mypy_cache",
        ".pytest_cache",
    }
)
_MAX_BYTES = 1_500_000

# Explicit provider-credential patterns -> (kind label, compiled regex).
_PROVIDER_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("anthropic_api_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{16,}")),
    # a key starts a token (never the ``sk-`` inside ``task-decomposition`` or
    # ``ask-user-option``) and carries at least 20 characters after ``sk-`` (real
    # OpenAI keys, ``sk-proj-…`` included, are far longer; QA stg3 Q3-01)
    (
        "openai_api_key",
        re.compile(r"(?<![A-Za-z0-9_\-])sk-(?!ant-)[A-Za-z0-9_\-]{20,}"),
    ),
    ("huggingface_token", re.compile(r"hf_[A-Za-z0-9]{16,}")),
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
)
#: a secret kind -> (what a reader calls it, the provider the credential is for); a
#: generic assignment names no provider (QA stg4 q3 N5: the page printed
#: "aws_access_key_id", provider "Not applicable (credential)")
SECRET_KINDS: dict[str, tuple[str, str | None]] = {
    "anthropic_api_key": ("Anthropic API key", "anthropic"),
    "openai_api_key": ("OpenAI API key", "openai"),
    "huggingface_token": ("Hugging Face access token", "huggingface"),
    "aws_access_key_id": ("AWS access key ID", "aws"),
    "generic_credential": ("Hardcoded credential", None),
}
#: what to do about a leaked key: it is compromised once committed
SECRET_FIX = (
    "Rotate or revoke this credential at its provider now (it is exposed to everyone "
    "who can read the repository or its history), remove it from the code and from "
    "the git history (git filter-repo or BFG), and load it at run time from a secret "
    "manager or an environment variable."
)


def secret_label(kind: str) -> str:
    return SECRET_KINDS.get(kind, (kind.replace("_", " "), None))[0]


# Generic: NAME = "value" / NAME: "value" where NAME hints at a credential.
_GENERIC_ASSIGN = re.compile(
    r"""(?P<name>[A-Za-z][A-Za-z0-9_]*"""
    r"""(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|APIKEY)[A-Za-z0-9_]*)"""
    r"""\s*[:=]\s*['"](?P<val>[^'"\s]{20,})['"]""",
    re.IGNORECASE,
)
# Values that are obviously NOT secrets (env indirection / templating).
_PLACEHOLDER = re.compile(
    r"\$\{|os\.environ|getenv|<[^>]+>|process\.env|change[_-]?me", re.IGNORECASE
)
# A generic-rule VALUE that is itself a NAME / path is a *reference to where a
# secret lives* (an env-var name to read, a file path, a label key), NOT a literal
# secret. Real credentials are random high-entropy tokens, not readable names.
# Removes the dominant FP class on real repos (e.g. chroma's `apiKeyEnvVar =
# "CHROMA_OPENAI_API_KEY"`, label `kubernetes.io/hostname`, path `/x/y.htpasswd`).
# A real random token (`sk-…`, hex, mixed-case base64) does not match any branch.
_NOT_SECRET_VALUE = re.compile(
    r"_*[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+"   # SCREAMING_SNAKE env-var name (CHROMA_API_KEY)
    r"|_*[a-z][a-z0-9]*(?:_[a-z0-9]+)+"  # snake_case identifier (_private_key)
    r"|[a-z]+(?:-[a-z]+)+"               # kebab-case word list (task-decomposition)
    r"|[~./]?[\w.\-]+(?:/[\w.\-]+)+"     # file path / label key (/x/y.htpasswd)
)
# A provider-pattern body that is a kebab-case word list (an HTML class, a CSS / slug
# identifier) is never a key: real keys are random, with digits or mixed case.
_KEBAB_WORDS = re.compile(r"[a-z]+(?:-[a-z]+)+")
# The value of an HTML ``class`` / JSX ``className`` attribute is a list of CSS class
# names, never a credential (``class="ask-user-option"``). Trade-off (review 6184914027
# nit): a provider key placed inside an open ``class`` / ``className`` value on its
# line is not reported.
_CLASS_ATTR_OPEN = re.compile(r"""\bclass(?:Name)?\s*=\s*\{?\s*["'`][^"'`]*$""")
# Documentation (a comment, a docstring, a doctest) shows example keys
# (``sk-abc123def456``, ``AKIAIOSFODNN7EXAMPLE``): one there is skipped only when it
# carries an example token or a sequential run, never a bare ``abc`` / ``123`` that a
# random key holds by chance (review 6184914027 M1: 0.3-0.7% of real keys skipped).
_EXAMPLE_TOKEN = re.compile(
    r"(?i:example|your[_-]|yourkey|dummy|placeholder|redacted|abc123|abcdef)"
    r"|x{8,}|X{8,}|\.\.\.|<|>|123456"
)
# a body this much below a random string's entropy for its length is a pattern
# (``sk-aaaa…``), not a key; length-aware, so a 20-character AWS id never trips it
_ENTROPY_FRACTION = 0.6
_LINE_COMMENT = re.compile(r"^\s*(?:#|//|/\*|\*|>>>|--|;)")

# Test fixtures carry mock / sequential dummy keys (sk-1234567890abcdef) that are
# not production secret leaks; a deployable-artifact scan skips them by convention.
_TEST_DIRS = frozenset(
    {"test", "tests", "__tests__", "__mocks__", "spec", "specs", "testdata"}
)
_TEST_FILE_RE = re.compile(
    r"(?:^test_|_test\.|\.test\.|\.spec\.|_spec\.)", re.IGNORECASE
)


def _is_test_file(rel: Path) -> bool:
    """True if ``rel`` (path RELATIVE to the scan root) is a test file/dir — so a
    fixture whose repo lives under an outer ``tests/`` dir is unaffected (its own
    root has no test segment)."""
    if _TEST_FILE_RE.search(rel.name):
        return True
    return any(part in _TEST_DIRS for part in rel.parts[:-1])


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _source_files(root: Path):
    for p in walk_files(root, _IGNORE_DIRS, lambda p: p.suffix.lower() in _SRC_EXT):
        if not _is_test_file(p.relative_to(root)):
            yield p


def _mask(value: str) -> str:
    """At most the first 4 characters of a secret survive (``sk-p…(51 chars)``): the
    description, SARIF and PDF quote this, never more of the value (QA stg3 Q3-07)."""
    return value[:4] + "…" + f"({len(value)} chars)" if len(value) > 16 else "***"


def _doc_spans(text: str) -> list[tuple[int, int]]:
    """Character spans of triple-quoted strings (Python docstrings / doctests)."""
    spans: list[tuple[int, int]] = []
    for m in re.finditer(r'(?s)("""|\'\'\')(.*?)\1', text):
        spans.append((m.start(), m.end()))
    return spans


def _in_docs(text: str, pos: int, spans: list[tuple[int, int]]) -> bool:
    """True when ``pos`` sits in a comment line, after a ``#`` / ``//`` on its line, or
    inside a triple-quoted string."""
    start = text.rfind("\n", 0, pos) + 1
    line_head = text[start:pos]
    if _LINE_COMMENT.match(line_head) or re.search(r"(?:^|\s)(?:#|//)\s", line_head):
        return True
    return any(a <= pos < b for a, b in spans)


def _looks_like_example(value: str) -> bool:
    if _EXAMPLE_TOKEN.search(value):
        return True
    floor = _ENTROPY_FRACTION * math.log2(max(2, min(len(value), 62)))
    return _shannon_entropy(value) < floor


def _in_class_attr(text: str, pos: int) -> bool:
    start = text.rfind("\n", 0, pos) + 1
    return bool(_CLASS_ATTR_OPEN.search(text[start:pos]))


def _provider_value_ok(kind: str, body: str) -> bool:
    """A provider-pattern hit is a key when its body is not a word list and not one
    repeated character run (``sk-`` + 20 ``x``)."""
    if _KEBAB_WORDS.fullmatch(body):
        return False
    return _shannon_entropy(body) >= 2.0


def _detect(text: str) -> list[tuple[str, str]]:
    """Return (kind, value) hits in one file's text (pre-dedup)."""
    return [(kind, value) for kind, value, _pos in _detect_at(text)]


def _detect_at(text: str) -> list[tuple[str, str, int]]:
    """(kind, value, offset) hits in one file's text (pre-dedup)."""
    hits: list[tuple[str, str, int]] = []
    spans = _doc_spans(text)
    for kind, pat in _PROVIDER_PATTERNS:
        for m in pat.finditer(text):
            value = m.group(0)
            body = value.split("-", 1)[1] if "-" in value else value
            if not _provider_value_ok(kind, body) or _in_class_attr(text, m.start()):
                continue
            if _in_docs(text, m.start(), spans) and _looks_like_example(body):
                continue
            hits.append((kind, value, m.start()))
    for m in _GENERIC_ASSIGN.finditer(text):
        val = m.group("val")
        if _in_docs(text, m.start("val"), spans) and _looks_like_example(val):
            continue
        # reject env-indirection placeholders AND values that are themselves a
        # NAME / path (env-var name, identifier, file path) rather than a literal.
        if _PLACEHOLDER.search(val) or _NOT_SECRET_VALUE.fullmatch(val):
            continue
        # generic rule needs real entropy so config strings ("Apache-2.0") don't trip it
        if _shannon_entropy(val) >= 3.0:
            hits.append(("generic_credential", val, m.start("val")))
    return hits


@register
class SecretScanner(Scanner):
    name = "secret"
    order = 30
    level = 1

    def matches(self, root: Path) -> bool:
        return True

    def scan(self, ctx: ScanContext) -> None:
        # Dedup by secret VALUE so a key matched by multiple rules is one finding.
        seen: dict[str, dict] = {}
        for path in _source_files(ctx.root):
            # None: a link, not a regular file, or over the limit
            text = read_text(path, _MAX_BYTES)
            if text is None:
                continue
            rel = path.relative_to(ctx.root).as_posix()
            for kind, value, pos in _detect_at(text):
                if value not in seen:
                    line = text.count("\n", 0, pos) + 1
                    seen[value] = {"kind": kind, "location": rel, "line": line}

        for value, info in sorted(seen.items()):
            # stable across processes (``hash()`` is salted per run)
            digest = int(hashlib.sha256(value.encode()).hexdigest(), 16) % (10**10)
            bom_ref = f"secret-{digest}"
            label, provider = SECRET_KINDS.get(info["kind"], (info["kind"], None))
            props = {
                "secret:kind": info["kind"],
                "secret:masked": _mask(value),
                "discovery:source": info["location"],
                # the SARIF result's region (QA stg3 Q3-13)
                "discovery:line": str(info["line"]),
            }
            if provider:
                props["secret:provider"] = provider
            comp = SecretComponent(bom_ref=bom_ref, name=label, properties=props)
            ctx.add_component(comp)
            ctx.add_flag(
                "HARDCODED_SECRET",
                bom_ref,
                severity="error",  # SARIF error == High impact
                message=(
                    f"Hardcoded {label} detected in {info['location']} "
                    f"({_mask(value)}); rotate or revoke it, remove it from the git "
                    "history and load it from a secret manager."
                ),
            )


__all__ = ["SECRET_FIX", "SECRET_KINDS", "SecretScanner", "secret_label"]
