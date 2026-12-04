"""Detect inline model REFERENCES in source text via a known-model dictionary.

The model-repo scanner finds a model from its ``MODEL_CARD.md`` / ``config.json``.
But most AI usage is an inline reference in application code —
``model="gpt-4o"``, ``new OllamaEmbeddingFunction("all-minilm-l6-v2")`` — with no
model card at all. This module recognizes those references.

Each entry is a regex anchored to a model FAMILY token (``gpt-``, ``claude-``,
``all-minilm-``, …), so a match is a real model identifier, not arbitrary text.
The dictionary is the deterministic core; an optional LLM enrichment pass (see
``model_ref_scan``) can add fuzzy matches but is off by default. Patterns are
case-insensitive and bounded by non-identifier characters so a namespaced ref
(``xenova/all-MiniLM-L6-v2``) yields the model token (``all-MiniLM-L6-v2``).
"""

from __future__ import annotations

import re
from collections.abc import Collection

from aibom.scan.parsers.code_text import mask

# (pattern, vendor). Bounded by (?<![\w-]) / (?![\w-]) so we capture the whole
# model token and never a substring of a longer identifier. A leading '/' or '.'
# is allowed before (namespaced refs) because those are not in [\w-].
_B = r"(?<![\w-]){}(?![\w-])"

# Optional HuggingFace-style "org/" prefix for repo-id embedding models. The org
# IS part of the canonical model id ("Xenova/all-MiniLM-L6-v2"), so capturing it
# yields the faithful identifier. Restricted to known orgs to avoid grabbing an
# arbitrary preceding path segment.
_ORG = (
    r"(?:(?:xenova|sentence-transformers|baai|thenlper|intfloat|chroma|nomic-ai|"
    r"mixedbread-ai|jinaai|hkunlp|nvidia|snowflake)/)?"
)
# A model-id "segment": alphanumerics with dots allowed ONLY inside a numeric
# version ("3.5", "v3.0"), never between letters — so a match cannot run into a
# domain/path ("gpt-index.readthedocs.io" stops at the family boundary).
# A numeric version may carry a unit/size suffix ("0.5b", "1.5B", "v0.1"), so a
# dotted number continues with letters/digits; otherwise "Qwen2-0.5B" was cut to
# "Qwen2-0" (the "B" after "0.5" broke the match and the regex backtracked).
_SEG = r"[a-z0-9]+(?:\.\d+[a-z0-9]*)*"
# Tail after a constrained first character: rest of the first segment, an
# optional version, then more '-'-joined segments.
_TAIL = rf"[a-z0-9]*(?:\.\d+[a-z0-9]*)*(?:-{_SEG})*"

# Amazon Bedrock model ids (QA round 2, Q2-05): ``[<geo>.]<provider>.<model>[:N]``,
# e.g. ``anthropic.claude-3-5-sonnet-20240620-v1:0``,
# ``us.anthropic.claude-3-7-sonnet-20250219-v1:0`` (a cross-Region inference
# profile), ``meta.llama3-70b-instruct-v1:0``, ``amazon.nova-pro-v1:0`` and the
# provisioned-throughput form ``…-v1:0:200k``. The whole id is the model's
# identifier: the bare ``claude-…`` family pattern below used to keep only
# ``claude-3-5-sonnet-20240620-v1``. Each Bedrock provider prefix must be followed
# by one of its model families, so ``meta.json``, ``amazon.com`` or ``mistral.ai``
# are never model ids. Provider prefix -> (model family words, vendor).
_BEDROCK_PROVIDERS: dict[str, tuple[str, str]] = {
    "anthropic": ("claude", "Anthropic"),
    "meta": ("llama", "Meta"),
    "amazon": ("titan|nova", "Amazon"),
    "mistral": ("mistral|mixtral|pixtral|ministral|codestral", "Mistral"),
    # the family word is followed by its series ("command-r", "embed-english"), so
    # prose such as "cohere.command docs" is no model id (review 6037909737 f6)
    "cohere": ("command-|embed-|rerank-", "Cohere"),
    "ai21": ("jamba|j2", "AI21 Labs"),
    # newer Bedrock providers (review 6037909737 of #498, m3): deepseek.r1-v1:0,
    # openai.gpt-oss-120b-1:0, writer.palmyra-x5-v1:0, qwen.qwen3-32b-v1:0
    "deepseek": ("r1|v3", "DeepSeek"),
    "openai": ("gpt-oss", "OpenAI"),
    "writer": ("palmyra", "Writer"),
    "qwen": ("qwen", "Alibaba"),
}
# Cross-Region inference profile geographies (the id's first label).
_BEDROCK_GEOS = ("us-gov", "us", "eu", "apac", "global")
_BEDROCK_SUFFIX = r"(?::\d+(?::\d+k)?)?"  # ":0", ":1", ":0:200k"
_BEDROCK_RE = re.compile(
    rf"(?<![\w-])(?:(?P<geo>{'|'.join(_BEDROCK_GEOS)})\.)?"
    r"(?P<provider>"
    + "|".join(rf"{p}\.(?:{fam})" for p, (fam, _v) in _BEDROCK_PROVIDERS.items())
    + rf")[a-z0-9]*(?:-[a-z0-9]+)*{_BEDROCK_SUFFIX}"
    # end of the id: no further id character (a sentence's full stop is fine)
    r"(?![\w:-]|\.\w)",
    re.IGNORECASE,
)


def parse_bedrock_id(name: str) -> dict[str, str] | None:
    """``{"vendor", "provider_prefix", "profile"?}`` for a whole Bedrock model id, else
    None. ``profile`` is the cross-Region inference profile geography (``us``)."""
    m = _BEDROCK_RE.fullmatch(name or "")
    if m is None:
        return None
    prefix = m.group("provider").split(".", 1)[0].lower()
    out = {"vendor": _BEDROCK_PROVIDERS[prefix][1], "provider_prefix": prefix}
    if m.group("geo"):
        out["profile"] = m.group("geo").lower()
    return out


# (raw pattern, vendor, org_prefix). ``org_prefix`` True prepends the optional
# HuggingFace "org/" repo prefix (_ORG). Compiled with the _B boundary below.
# Family first-segments are constrained to real model-name starts (a digit or a
# known size/series word), so prose like "command", "claude-desktop",
# "gemini-api" is NOT mistaken for a model.
_RAW: list[tuple[str, str, bool]] = [
    # OpenAI — gpt model ids start with a digit (gpt-4o, gpt-3.5) or 'o' (gpt-oss)
    (rf"gpt-[0-9o]{_TAIL}", "OpenAI", False),
    # gpt- family words: gpt-image-1, gpt-realtime, gpt-audio, gpt-oss
    (rf"gpt-(?:image|realtime|audio|oss|4o|4-1){_TAIL}", "OpenAI", False),
    (rf"text-embedding-[a-z0-9]{_TAIL}", "OpenAI", False),
    (r"text-(?:davinci|curie|babbage|ada)-\d+", "OpenAI", False),
    (r"davinci-instruct[\w.-]*", "OpenAI", False),  # davinci-instruct-beta-v3
    (r"whisper-\d[\w.-]*", "OpenAI", False),        # whisper-1
    (r"dall-e-\d", "OpenAI", False),                # dall-e-3
    # o-series reasoning models: o3, o4-mini, o3-deep-research, o4-mini-2025-04-16
    (r"o[1-4](?:-(?:mini|preview|pro|deep-research))+[\w.-]*", "OpenAI", False),
    (r"o[1-4]-\d{4}-\d\d-\d\d", "OpenAI", False),
    # Anthropic
    (rf"claude-(?:[0-9]|instant|opus|sonnet|haiku){_TAIL}", "Anthropic", False),
    # Google
    (rf"gemini-(?:[0-9]|pro|nano|ultra|flash|embedding){_TAIL}", "Google", False),
    (r"embedding-00\d", "Google", False),  # embedding-001
    (r"textembedding-gecko(?:-\w+)?", "Google", False),
    # Cohere — require a series suffix so the bare word "command" is not a model
    (r"embed-(?:english|multilingual)[\w.-]*", "Cohere", False),
    (r"multilingual-\d+-\d+", "Cohere", False),  # multilingual-22-12
    (rf"command-(?:r(?:-plus)?|light|nightly)(?:-{_SEG})*", "Cohere", False),
    # Mistral
    (rf"(?:mistral|mixtral|codestral)-[a-z0-9]{_TAIL}", "Mistral", False),
    # Google Gemma open weights (gemma2, gemma-2-9b-it, gemma3, codegemma-7b): a
    # version digit is required, so the word "gemma" alone is not a model
    (rf"(?:code)?gemma-?\d{_TAIL}", "Google", False),
    # Meta Llama
    (rf"(?:code)?llama-?[234]{_TAIL}", "Meta", False),
    # AWS Bedrock first-party models (Titan / Nova), incl. "amazon." purl prefix
    (r"(?:amazon\.)?titan-(?:text|embed|image|tg1)[\w.-]*", "Amazon", False),
    (r"(?:amazon\.)?nova-(?:micro|lite|pro|premier|canvas|reel)[\w.-]*",
     "Amazon", False),
    # sentence-transformers / HuggingFace embedding models (optional "org/" prefix)
    (r"all-minilm-l\d+-v\d+[\w.-]*", "sentence-transformers", True),
    (r"all-mpnet-base-v\d+", "sentence-transformers", True),
    (r"paraphrase-[\w.-]*minilm[\w.-]*", "sentence-transformers", True),
    (r"(?:multilingual-)?e5-(?:small|base|large)[\w.-]*", "HuggingFace", True),
    (r"bge-(?:small|base|large|m3)[\w.-]*", "HuggingFace", True),
    (r"gte-(?:small|base|large)[\w.-]*", "HuggingFace", True),
    (r"nomic-embed-text-v\d+(?:\.\d+)?", "Nomic", False),
    (r"jina-embeddings-v\d+[\w.-]*", "Jina", False),  # ...-v2-base-code
    # OpenAI speech / moderation / completion generations
    (r"tts-\d[\w.-]*", "OpenAI", False),                  # tts-1, tts-1-hd
    (r"omni-moderation[\w.-]*", "OpenAI", False),         # omni-moderation-latest
    (r"text-moderation[\w.-]*", "OpenAI", False),
    (r"(?:babbage|davinci)-\d{3}", "OpenAI", False),      # babbage-002, davinci-002
    # Alibaba Qwen (qwen2-vl-2b-instruct, qwen3-4b, qwen2.5-0.5b-instruct)
    (rf"qwen[\d.]+(?:-vl|-coder|-math|-audio)?{_TAIL}", "Alibaba", False),
    # Voyage AI embeddings (voyage-3-large, voyage-code-2)
    (
        r"voyage-(?:[0-9]|code|large|lite|finance|law|multilingual)[\w.-]*",
        "Voyage",
        False,
    ),
    # HKUNLP Instructor + SpanMarker NER embedding/encoder models
    (r"instructor-(?:xl|large|base)[\w.-]*", "HKUNLP", True),
    (r"span-marker-[\w.-]+", "HuggingFace", True),
]
_FAMILIES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(_B.format((_ORG + pat) if org else pat), re.I), vendor)
    for pat, vendor, org in _RAW
]


def _matches(text: str):
    """``(start, name, vendor)`` for every model reference in ``text``: Bedrock ids
    first, then the family patterns in order. A span one pattern claimed is not
    matched again by a later one, so a Bedrock id never also yields its bare
    ``claude-…`` tail."""
    claimed: list[tuple[int, int]] = []
    for m in _BEDROCK_RE.finditer(text):
        prefix = m.group("provider").split(".", 1)[0].lower()
        claimed.append(m.span())
        yield m.start(), m.group(0), _BEDROCK_PROVIDERS[prefix][1]
    for pattern, vendor in _FAMILIES:
        for m in pattern.finditer(text):
            start, end = m.span()
            if any(a < end and start < b for a, b in claimed):
                continue
            yield start, m.group(0), vendor


def find_model_refs(text: str) -> dict[str, str]:
    """Map every model reference in ``text`` to its vendor (first match wins).

    Keys preserve the source casing of the model id; de-dup is case-insensitive
    (the first occurrence's casing is kept). Returns ``{}`` for no matches.
    """
    found: dict[str, str] = {}
    lowered_seen: set[str] = set()
    for _start, name, vendor in _matches(text):
        low = name.lower()
        if low not in lowered_seen:
            lowered_seen.add(low)
            found[name] = vendor
    return found


# ── usage vs catalog disambiguation ──────────────────────────────────────────
# A model NAME in a provider's *supported-model registry* (a list/dict/enum the
# library ships) is NOT the same as a model the code actually USES. The first is
# CATALOG over-counting (most of chroma's "46"); the second is real USAGE. We
# classify each reference by the SYNTAX around it.

# The reference is being loaded/called -> USAGE.
_USAGE_CONTEXT = re.compile(
    r"(?:"
    r"\bmodel(?:_name|_id|_path)?\s*[=:]\s*['\"]|"  # model="…" / model_name: "…"
    r"from_pretrained\s*\(\s*['\"]|"  # AutoModel.from_pretrained("…")
    r"SentenceTransformer\s*\(\s*['\"]|"  # SentenceTransformer("…")
    r"\bpipeline\s*\(|"  # transformers pipeline(...)
    r"EmbeddingFunction\s*\(|OllamaEmbeddingFunction\s*\(|"
    r"\.(?:chat|completions|complete|embed|generate|invoke|converse)\s*\(|"
    # Bedrock: modelId= / ModelId: / model_arn=, invoke_model(…), the JS commands
    # (review 6037909737 of #498, M2: modelId="eu.anthropic…" read as a catalog)
    r"\b(?:modelId|ModelId|modelArn|model_arn)\s*[=:]\s*['\"]|"
    r"\b(?:invoke_model|invoke_model_with_response_stream|converse_stream)\s*\(|"
    r"\b(?:InvokeModelCommand|InvokeModelWithResponseStreamCommand|ConverseCommand|"
    r"ConverseStreamCommand)\s*\(|"
    r"\b(?:MODEL|LLM|EMBED(?:DING)?_MODEL|GEN_MODEL|CLAUDE_MODEL)\b\s*[:=]\s*['\"]|"
    # a *_model setting / field with the model as its value or default:
    #   judge_model: str = Field(default="gpt-4o")   embedding_model = "bge-m3"
    r"\b[a-z_]*_model(?:_name|_id)?\s*(?::\s*[\w\[\]|. ]+)?=\s*"
    r"(?:Field\s*\(\s*(?:default\s*=\s*)?)?['\"]|"
    # an environment / .env setting or a module constant: OPENAI_MODEL=gpt-4o,
    # ROUTER_JUDGE_MODEL="…", MODEL_NAME=gpt-4.1, OPENAI_MODEL_DEFAULT = "gpt-4o",
    # BEDROCK_MODEL_ARN: str = "…" (review 6152622568 of #530, M1: the app's default
    # model in pcap-hunter app/config.py read as a catalog mention)
    r"^\s*(?:export\s+)?(?:[A-Z][A-Z0-9_]*_)?MODEL(?:_NAME|_ID|_ARN)?(?:_DEFAULT)?"
    r"\s*(?::\s*[\w\[\]|. ]+)?=\s*['\"]?|"
    # deployment configuration (re-review 6154351811 of #530, M1b): a compose
    # environment list ``- OPENAI_MODEL=gpt-4o`` or map ``OPENAI_MODEL: gpt-4o``, Helm
    # values ``LLM_MODEL: gpt-4o``; the name upper-case, as an environment variable's
    r"^\s*(?:-\s*)?(?-i:(?:[A-Z][A-Z0-9_]*_)?MODEL(?:_NAME|_ID|_ARN)?(?:_DEFAULT)?)"
    r"\s*[:=]\s*['\"]?|"
    # the default of an environment lookup: os.getenv("OPENAI_MODEL", "o3-mini"),
    # os.environ.get("M", "…"), process.env.MODEL || "…" / ?? "…"
    r"\b(?:getenv|environ\.get|env\.get)\s*\(\s*['\"][^'\"]*['\"]\s*,\s*['\"]|"
    r"process\.env\.\w+\s*(?:\|\||\?\?)\s*['\"]"
    r")",
    re.IGNORECASE,
)
# A model as the value of a ``model`` key: a request body or payload dict
# (``json={"model": "gpt-4.1"}``, ``"model": "…",``) or an unquoted YAML value
# (``model: claude-3-5-sonnet-20241022``). Matched on the text right BEFORE the
# reference, so the reference is the key's value itself (a docstring such as
# ``model_name: Model name (e.g. "gpt-4")`` is not). Usage, unless the line or the
# line before reads as a catalog (a pricing / supported-models table also has
# ``"model"`` keys).
_KEYED_USAGE = re.compile(
    r"""(?:['"]model(?:_name|_id)?['"]\s*:\s*['"](?:[\w.-]+/)?|"""
    r"""^\s*-?\s*model(?:_name|_id)?\s*:\s*['"]?(?:[\w.-]+/)?)$""",
    re.IGNORECASE,
)
# A model id in a REST path: /v1beta/models/gemini-1.5-flash:generateContent,
# Bedrock /model/<id>/invoke.
_URL_PATH = re.compile(r"/models?/$", re.IGNORECASE)
# The reference sits in a registry / catalog / docs / comment -> CATALOG.
_CATALOG_HINT = re.compile(
    r"(?:supported|available|allowed|known|valid|registry|catalog|_models\b|"
    r"models\s*[:=]\s*[\[{(]|model_list|choices|enum|mapping|alias)",
    re.IGNORECASE,
)
# An environment lookup split over lines (black style): ``os.getenv(`` ends the line
# before, ``"NAME", "<model>"`` starts this one.
_ENV_CALL_OPEN = re.compile(r"\b(?:getenv|environ\.get|env\.get)\s*\(\s*$")
_ENV_DEFAULT_ARG = re.compile(r"""^\s*['"][^'"]*['"]\s*,\s*['"]""")
_COMMENT = re.compile(r"^\s*(?:#|//|\*|/\*|-{1,}|\|)")  # comment / md table / list row


# A Kubernetes container env entry: ``- name: OPENAI_MODEL`` then ``value: gpt-4o``
# (re-review 6154351811 of #530, M1b)
_K8S_ENV_NAME = re.compile(
    r"""^\s*-\s*name\s*:\s*['"]?[A-Z0-9_]*MODEL[A-Z0-9_]*['"]?\s*$"""
)
_K8S_ENV_VALUE = re.compile(r"^\s*value\s*:")


def _classify(line: str, prev: str, before: str = "") -> str:
    """usage | catalog for a reference, from its line (+ the preceding line);
    ``before`` is the text of the line before the reference."""
    if _USAGE_CONTEXT.search(line) or (
        _ENV_CALL_OPEN.search(prev) and _ENV_DEFAULT_ARG.match(line)
    ) or (_K8S_ENV_VALUE.match(line) and _K8S_ENV_NAME.match(prev)):
        return "usage"
    if _COMMENT.match(line) or _CATALOG_HINT.search(line) or _CATALOG_HINT.search(prev):
        return "catalog"
    if _KEYED_USAGE.search(before) or _URL_PATH.search(before):
        return "usage"
    # A line that is just a quoted string in a collection ("foo", / 'foo':) with
    # no call around it reads as a catalog entry; default ambiguous -> catalog,
    # since catalog over-counting is the documented failure mode.
    if re.match(r"""^\s*['"][^'"]+['"]\s*[,:\]})]?\s*$""", line):
        return "catalog"
    return "catalog"


def _in_comment(text: str, lang: str | None) -> list[bool] | None:
    """Per character: whether it is inside a comment of ``lang`` source (``py``:
    ``#``; ``js``: ``//`` and ``/* */``; strings are never comments), or None when
    the text is not source code (Markdown, JSON …)."""
    if lang is None:
        return None
    code, _bare = mask(text, lang)
    return [a != b for a, b in zip(code, text, strict=True)]


# Terraform: ``variable "custom_model_id" { default = "amazon.titan-text-express-v1" }``
# is the module's model when the module reads ``var.custom_model_id`` (review
# 6152622568 of #530, M1: aws-ia/terraform-aws-bedrock listed 0 models).
_TF_VARIABLE = re.compile(r'^\s*variable\s+"([^"]+)"\s*\{')
_TF_DEFAULT = re.compile(r"^\s*default\s*=")
_TF_VAR_REF = re.compile(r"\bvar\.([A-Za-z_][\w-]*)")
# A list the code picks a model from at run time: ``m = random.choice(CANDIDATES)``,
# ``random.sample(MODELS, 1)``, ``secrets.choice(POOL)`` (review 6152622568, M1)
_PICK_CALL = re.compile(
    r"\b(?:random|secrets|rng|np\.random|numpy\.random)\.(?:choice|choices|sample)"
    r"\s*\(\s*([A-Za-z_][\w]*)\b"
)


def tf_variable_refs(text: str) -> set[str]:
    """The Terraform variables a ``.tf`` text reads (``var.<name>``)."""
    return set(_TF_VAR_REF.findall(text))


def _tf_model_defaults(lines: list[str], used: Collection[str] | None) -> set[int]:
    """Indexes of the ``default = …`` lines of the ``variable`` blocks whose name
    names a model and that the module reads (``used``; None: every one)."""
    out: set[int] = set()
    name: str | None = None
    depth = 0
    for i, line in enumerate(lines):
        if name is None:
            m = _TF_VARIABLE.match(line)
            if m:
                name = m.group(1)
                depth = line.count("{") - line.count("}")
                if depth <= 0:
                    name = None
            continue
        if (
            depth == 1
            and "model" in name.lower()
            and _TF_DEFAULT.match(line)
            and (used is None or name in used)
        ):
            out.add(i)
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            name = None
    return out


def _picked_lists(lines: list[str], text: str) -> set[int]:
    """Indexes of the lines of a list assignment the code picks a model from."""
    names = set(_PICK_CALL.findall(text))
    out: set[int] = set()
    if not names:
        return out
    start = re.compile(
        r"^\s*(" + "|".join(map(re.escape, sorted(names))) + r")\s*(?::[^=]+)?=\s*[\[(]"
    )
    i = 0
    while i < len(lines):
        if start.match(lines[i]):
            depth = 0
            j = i
            while j < len(lines):
                out.add(j)
                depth += sum(lines[j].count(c) for c in "[(") - sum(
                    lines[j].count(c) for c in "])"
                )
                if depth <= 0:
                    break
                j += 1
            i = j
        i += 1
    return out


def find_model_refs_ctx(
    text: str, lang: str | None = None, *, tf_used: Collection[str] | None = None
) -> dict[str, tuple[str, str]]:
    """Map each model reference to ``(vendor, reference_type)``.

    ``reference_type`` is ``"usage"`` (the code loads/calls the model) or
    ``"catalog"`` (the name appears in a supported-model list/registry/doc). A
    name seen in BOTH contexts is promoted to ``"usage"`` (real use dominates).
    De-dup is case-insensitive; the casing of the first string literal naming it is
    kept (the API id), else the first occurrence's.

    ``lang`` (``py`` / ``js``, :func:`aibom.scan.parsers.code_text.language_of`)
    marks ``text`` as source code: a reference inside a comment, such as the
    commented-out ``# llm = HuggingFaceHub(repo_id="google/flan-t5-xxl")`` or a
    trailing ``# or model="gpt-4-turbo"``, is a mention (catalog), never usage,
    whatever call it names (review of #498 round 3: ask-multiple-pdfs counted a
    commented-out instructor-xl as a model in use).
    """
    commented = _in_comment(text, lang)
    lines = text.splitlines()
    # lines whose models the code selects although no call is on them (M1 above)
    selected = _picked_lists(lines, text)
    if re.search(r'^\s*variable\s+"', text, re.MULTILINE):
        selected |= _tf_model_defaults(lines, tf_used)
    # Map each match to the line it occurs on via cumulative offsets.
    offsets: list[int] = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln) + 1  # +1 for the stripped newline

    def line_index(idx: int) -> int:
        # binary-ish: last offset <= idx
        lo, hi = 0, len(offsets) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if offsets[mid] <= idx:
                lo = mid
            else:
                hi = mid - 1
        return lo

    found: dict[str, tuple[str, str]] = {}
    casing: dict[str, str] = {}
    literal_casing: set[str] = set()
    from aibom.scan.parsers.ollama_tags import is_ollama_family, valid_tag

    for pos, name, vendor in _matches(text):
        low = name.lower()
        # ``llama3:hits`` (a cache key) is no model: a family name followed by a
        # ``:part`` that is no Ollama tag (review 6063929550 of #498, R5-M1). Only
        # for a family Ollama serves: ``models/gemini-1.5-flash:generateContent``
        # is a REST path naming a hosted model
        after_name = text[pos + len(name) : pos + len(name) + 60]
        colon = re.match(r":([A-Za-z_][\w.-]*)", after_name)
        if colon and is_ollama_family(name) and not valid_tag(
            f"{name}:{colon.group(1)}"
        ) and parse_bedrock_id(name) is None:
            continue
        li = line_index(pos) if offsets else 0
        line = lines[li] if li < len(lines) else ""
        prev = lines[li - 1] if li > 0 else ""
        start = offsets[li] if offsets else 0
        if commented is not None and pos < len(commented) and commented[pos]:
            rtype = "catalog"
        elif li in selected:
            rtype = "usage"
        else:
            rtype = _classify(line, prev, text[start:pos])
        # the spelling of the API id the code passes (a string literal, "gpt-4o")
        # wins over prose ("OpenAI Vision (GPT-4o)" in a docstring; QA stg3 Q3-09)
        quote = text[pos - 1] if pos > 0 else ""
        literal = quote in ("'", '"') and text[pos + len(name) :][:1] == quote
        if literal and low not in literal_casing:
            casing[low] = name
            literal_casing.add(low)
        casing.setdefault(low, name)
        if low not in found:
            found[low] = (vendor, rtype)
        elif rtype == "usage" and found[low][1] != "usage":
            found[low] = (found[low][0], "usage")  # promote to usage
    return {casing[low]: v for low, v in found.items()}


# ── Hugging Face Hub repository ids ──────────────────────────────────────────
# The identifier an open-weights model is published under is its Hub repository id
# ``<org>/<name>`` (``openai/whisper-large-v3``, ``pyannote/speaker-diarization-3.1``),
# the id OWASP's AIBOM guidance and the purl ``huggingface`` type use. The family
# dictionary above knows a fixed set of families; an id in a Hub loading context is
# a model whatever its family. Recognised only where the code loads it from the Hub:
# the first argument of a loader (``from_pretrained("…")``, ``pipeline(…,
# model="…")``, ``SentenceTransformer("…")``, ``hf_hub_download(repo_id="…")``, a
# LangChain ``HuggingFace*(model_name="…")``) or the default of a command-line
# option named for a model (``add_argument("--model-name", default="…")``). A
# provider-prefixed route such as LiteLLM's ``model="openai/gpt-4o"`` is not a Hub id
# and is not matched (no loader around it).
_HF_LOADER = (
    r"(?:\.from_pretrained|\bpipeline|\bSentenceTransformer|\bCrossEncoder|"
    r"\bhf_hub_download|\bsnapshot_download|\bInferenceClient|\bHuggingFace\w*)"
)
_HF_STR = r"""(?:'[^'\n]*'|"[^"\n]*")"""
_HF_ID = (
    r"""['"](?P<org>[A-Za-z0-9][\w.-]{0,95})/(?P<name>[A-Za-z0-9][\w.-]{0,95})['"]"""
)
_HF_REF = re.compile(
    rf"""(?:{_HF_LOADER}\s*\((?:[^()'"]|{_HF_STR}){{0,400}}?"""
    r"""(?:\b(?:model|model_name|model_id|repo_id|pretrained_model_name_or_path|"""
    r"""model_name_or_path|checkpoint)\s*=\s*)?|"""
    rf"""\b(?:add_argument|option)\s*\(\s*['"]-{{1,2}}[\w-]*model[\w-]*['"]"""
    rf"""(?:[^()'"]|{_HF_STR}){{0,400}}?\bdefault\s*=\s*)"""
    + _HF_ID,
    re.IGNORECASE,
)
# ``<dir>/<name>`` strings that are local paths, not Hub repositories, and MIME types
_HF_NOT_ORG = frozenset({
    "models", "model", "checkpoints", "checkpoint", "ckpt", "ckpts", "output",
    "outputs", "data", "weights", "saved_models", "pretrained", "tmp", "runs",
    "results", "src", "local", "cache", "artifacts", "application", "text", "image",
    "audio", "video", "multipart",
})
_HF_FILE = re.compile(
    r"\.(?:py|json|jsonl|txt|csv|bin|pt|pth|ckpt|safetensors|gguf|ggml|onnx|yaml|"
    r"yml|pkl|h5|tflite|model|zip|tar|gz)$",
    re.IGNORECASE,
)
# Hub organisation -> the model's publisher, where the org is not the maker's name
_HF_ORG_VENDOR = {
    "openai": "OpenAI", "meta-llama": "Meta", "facebook": "Meta",
    "mistralai": "Mistral",
    "google": "Google", "google-bert": "Google", "microsoft": "Microsoft",
    "qwen": "Alibaba", "alibaba-nlp": "Alibaba", "deepseek-ai": "DeepSeek",
    "anthropic": "Anthropic", "cohereforai": "Cohere", "coherelabs": "Cohere",
    "baai": "HuggingFace", "intfloat": "HuggingFace", "thenlper": "HuggingFace",
    "sentence-transformers": "sentence-transformers", "nomic-ai": "Nomic",
    "jinaai": "Jina", "hkunlp": "HKUNLP", "amazon": "Amazon", "nvidia": "NVIDIA",
    "stabilityai": "Stability AI", "tiiuae": "TII", "bigscience": "BigScience",
}


# An org-less (legacy) Hub id (``bert-base-uncased``, ``gpt2``), accepted only with
# strong context (review 6062066749 of #498, m4): the first argument of
# ``.from_pretrained(`` / ``SentenceTransformer(`` / ``CrossEncoder(``, or the
# ``model=`` of ``pipeline(``; a model-shaped name (a digit or a hyphen), never a path.
_HF_BARE_REF = re.compile(
    r"""(?:\.from_pretrained|\bSentenceTransformer|\bCrossEncoder)\s*\(\s*"""
    r"""['"](?P<id>[A-Za-z][\w.-]{1,95})['"]|"""
    r"""\bpipeline\s*\((?:[^()'"]|'[^'\n]*'|"[^"\n]*"){0,200}?\bmodel\s*=\s*"""
    r"""['"](?P<id2>[A-Za-z][\w.-]{1,95})['"]"""
)


def _bare_hub_ok(name: str) -> bool:
    return bool(
        re.search(r"[\d-]", name)
        and not _HF_FILE.search(name)
        and name.lower() not in _HF_NOT_ORG
        and ".." not in name
    )


def hf_vendor(org: str) -> str:
    """The publisher of a Hub model from its organisation (the org itself when it is
    not a known maker's alias)."""
    return _HF_ORG_VENDOR.get(org.lower(), org)


def find_hf_repo_ids(text: str, lang: str | None = None) -> dict[str, str]:
    """``{"<org>/<name>": vendor}`` for every Hugging Face Hub repository id the text
    loads (see ``_HF_REF``). When ``lang`` marks the text as source code, an id in a
    comment, or a "loader" call written inside a string, is not a load.
    First occurrence's casing is kept; de-dup is case-insensitive."""
    masked = mask(text, lang) if lang is not None else None
    found: dict[str, str] = {}
    seen: set[str] = set()
    for m in _HF_REF.finditer(text):
        org, name = m.group("org"), m.group("name")
        if masked is not None and (
            masked[0][m.start("org")] != text[m.start("org")]  # in a comment
            or masked[1][m.start()] != text[m.start()]  # the "loader" is in a string
        ):
            continue
        if org.lower() in _HF_NOT_ORG or _HF_FILE.search(name) or ".." in name:
            continue
        hub_id = f"{org}/{name}"
        if hub_id.lower() in seen:
            continue
        seen.add(hub_id.lower())
        family = find_model_refs(name)
        found[hub_id] = next(iter(family.values())) if family else hf_vendor(org)
    for m in _HF_BARE_REF.finditer(text):
        name = m.group("id") or m.group("id2")
        pos = m.start("id") if m.group("id") else m.start("id2")
        if masked is not None and (
            masked[0][pos] != text[pos] or masked[1][m.start()] != text[m.start()]
        ):
            continue
        if not _bare_hub_ok(name) or name.lower() in seen:
            continue
        seen.add(name.lower())
        family = find_model_refs(name)
        found[name] = next(iter(family.values())) if family else "HuggingFace"
    return found


def hf_purl(hub_id: str) -> str:
    """The package URL of a Hub model (purl type ``huggingface``: namespace = the
    organisation, name = the repository, both case-sensitive)."""
    org, _, name = hub_id.partition("/")
    if not name:  # an org-less (legacy) id
        return f"pkg:huggingface/{org}"
    return f"pkg:huggingface/{org}/{name}"


__all__ = [
    "find_hf_repo_ids",
    "find_model_refs",
    "find_model_refs_ctx",
    "tf_variable_refs",
    "hf_purl",
    "hf_vendor",
    "parse_bedrock_id",
]
