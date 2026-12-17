# ruff: noqa: E501 - probe sources are kept on one line each
"""Review 6127363316 of #516: more snippet shapes that let key pieces through, and names masked by mistake.

- m1: a JavaScript regex literal after ``+ - * % < > ~ ^``, ``=>`` or a keyword (``typeof``, ``in``, ``of``,
  ``case``, ``yield``, ``await``, ``void``, ``delete``, ``throw``) was read as a division, so a key in it with no
  run of 16 characters reached the snippet (``pick(base + /<10hex>\\.<10hex>/.source)``). Division stays
  division (``a / b / c``, ``x++ / 2``).
- m2: a subscript key or setting name with ``.`` separators was kept whole (``cfg.get("<14hex>.<14hex>")``,
  ``M["<b64url8>.<b64url8>"]``), and so were short key pieces split over two subscripts or getters. A literal
  is kept as a name only when every ``.`` part of 8 or more characters is a plain identifier.
- m3: names with a digit inside a camel word, a ``-`` or a short number were masked (``AutoModelForSeq2SeqLM``,
  ``deployment_name_gpt4o``, ``MODELS["gpt-4o-mini-2024-07-18"]``); they read unmasked again.

Every value below is generated when the test runs; none is a real credential.
"""

from __future__ import annotations

import base64
import json
import pathlib
import random
import secrets
import string
import uuid

import pytest

from aibom.integrations.devsecshield import scan_to_devsecshield
from aibom.scan.parsers.code_text import MASKED, snippet_text

_ALNUM = string.ascii_letters + string.digits


def _hex(n: int) -> str:
    return secrets.token_hex(n)[:n]


def _fake(n: int) -> str:
    return "Zq" + "".join(secrets.choice(_ALNUM) for _ in range(n - 2))


def _frags(value: str, size: int = 8) -> set[str]:
    """Every 8-character window of ``value`` made of token characters (a ``.`` or ``\\`` in a window is
    not a fragment the output can show verbatim)."""
    return {value[i : i + size] for i in range(len(value) - size + 1)
            if all(c.isalnum() or c in "_-" for c in value[i : i + size])}


def _clean(value: str, text: str) -> bool:
    return not any(f in text for f in _frags(value))


def _scan(tmp_path: pathlib.Path, files: dict[str, str]) -> str:
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return json.dumps(scan_to_devsecshield(str(tmp_path), level=4), default=str)


_TS = 'import OpenAI from "openai";\nconst c = new OpenAI();\nawait c.chat.completions.create({ model: %s, messages: [] });\n'
_PY = "import os\nfrom langchain_openai import ChatOpenAI\nllm = ChatOpenAI(model=%s)\n"


# ---- m1: a regex literal after an operator or a keyword -------------------------------------------------
@pytest.mark.parametrize("before", ["base +", "x -", "a *", "a %", "a <", "a >", "~", "a ^", "() =>",
                                    "typeof", "k in", "for (const m of", "case", "yield", "await", "void",
                                    "delete", "throw", "return"])
def test_a_regex_literal_after_an_operator_or_keyword_is_masked(before):
    key = f"{_hex(10)}\\.{_hex(10)}\\.{_hex(10)}"
    out = snippet_text(f"pick({before} /{key}/.source)")
    assert _clean(key.replace("\\", ""), out), out
    assert f"/{MASKED}/" in out, out


def test_a_base64_regex_after_plus_is_masked():
    key = base64.b64encode(secrets.token_bytes(30)).decode().replace("/", "\\/")
    out = snippet_text(f"pick(x + /{key}/)")
    assert _clean(key.replace("\\", ""), out), out


@pytest.mark.parametrize("expr", ["a / b / c", "x++ / 2", "x-- / 2", "(a + b) / 2", "arr[i] / n",
                                  "a.length / 2 / 3", "index / 2", "begin / 2", "x.in / 2", "tokens // 2",
                                  "a * b / c", "pick(a, b) / 2"])
def test_division_stays_division(expr):
    assert snippet_text(expr) == expr


def test_a_block_comment_is_masked_and_does_not_open_a_regex():
    key = f"Zq{_hex(7)}+{_hex(8)}/{_hex(4)}"
    out = snippet_text(f"pick(a, b) /* {key} */ / 2")
    assert out == f"pick(a, b) /*{MASKED}*/ / 2", out


@pytest.mark.parametrize("expr", ["pick(base + /{k}/.source)", "pick(() => /{k}/)", "pick(typeof /{k}/)"])
def test_the_m1_regex_shapes_are_clean_in_every_output(tmp_path, expr):
    key = f"{_hex(10)}\\.{_hex(10)}\\.{_hex(10)}"
    blob = _scan(tmp_path, {"a.ts": _TS % expr.replace("{k}", key)})
    assert _clean(key.replace("\\", ""), blob)


# ---- m2: dotted names and key pieces in names ----------------------------------------------------------
def _b64url(n: int) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(n)).decode().rstrip("=")


@pytest.mark.parametrize("make", [
    lambda: (k := f"{_hex(14)}.{_hex(14)}", f'cfg.get("{k}")'),
    lambda: (k := f"{_hex(7)}.{_hex(7)}.{_hex(7)}.{_hex(7)}", f'os.getenv("{k}")'),
    lambda: (k := f"Zq{_hex(13)}", f'M["{k[:14]}"] + M["{k[14:]}"]'),
    lambda: (k := f"Zq{_hex(13)}", f'os.getenv("{k[:14]}") + os.getenv("{k[14:]}")'),
    lambda: (k := f"Zq{_rand(_ALNUM, 10)}.Zq{_rand(_ALNUM, 10)}", f'M["{k}"]'),
])
def test_a_key_in_a_dotted_or_split_name_is_masked(make):
    for _ in range(20):
        key, expr = make()
        out = snippet_text(expr)
        assert _clean(key, out), out


def test_a_b64url_dotted_subscript_key_is_masked():
    rng = random.Random(12)
    for _ in range(500):
        k = base64.urlsafe_b64encode(rng.randbytes(12)).decode()
        out = snippet_text(f'M["{k[:8]}.{k[8:]}"]')
        assert _clean(k, out), out


@pytest.mark.parametrize("expr", ['cfg.get("{k}")', 'M["{k}"] + M["{j}"]', 'os.getenv("{k}") + os.getenv("{j}")'])
def test_the_m2_name_shapes_are_clean_in_every_output(tmp_path, expr):
    key = f"{_hex(14)}.{_hex(14)}"
    second = _hex(14)
    blob = _scan(tmp_path, {"app.py": _PY % expr.replace("{k}", key).replace("{j}", second)})
    assert _clean(key, blob) and _clean(second, blob)


# ---- m3: names stay readable ---------------------------------------------------------------------------
@pytest.mark.parametrize("name", [
    "AutoModelForSeq2SeqLM.from_pretrained(name)",
    "Qwen2ForCausalLM.from_pretrained(path)",
    "T5ForConditionalGeneration.from_pretrained(m)",
    "Blip2ForConditionalGeneration.from_pretrained(m)",
    "Wav2Vec2ForSequenceClassification.from_pretrained(m)",
    "client.chat.completions.create(model=deployment_name_gpt4o)",
    'os.getenv("AZURE_OPENAI_DEPLOYMENT_2024")',
    'MODELS["gpt-4o-mini-2024-07-18"]',
    'CFG["claude-3-5-sonnet-20241022"]',
    "AutoTokenizer.from_pretrained(TOKENIZER_PATH_LLAMA3_70B)",
    'self.config["llm.default_model"]',
    'cfg.get("models.chat-primary")',
    'CONFIG["openai.apiKeyName"]',
    'M["LLM.MODEL_NAME"]',
    "SentenceTransformer(EMBEDDING_MODEL_ALL_MINILM_L6_V2)",
    "AutoModelForCausalLM.from_pretrained(m)",
])
def test_m3_names_stay_readable(name):
    assert snippet_text(name) == name


_RNG = random.Random(6127363316)  # seeded: the mixed-case shapes below are a fixed sample


def _rand(alphabet: str, n: int) -> str:
    return "".join(_RNG.choice(alphabet) for _ in range(n))


@pytest.mark.parametrize("make", [
    lambda: _rand("0123456789abcdef", _RNG.randrange(16, 41)),
    lambda: "Zq" + _rand("0123456789abcdef", _RNG.randrange(14, 39)),
    lambda: _rand(_ALNUM, _RNG.randrange(32, 49)),
    lambda: _rand(_ALNUM + "-_", _RNG.randrange(32, 49)),
    lambda: base64.b64encode(_RNG.randbytes(_RNG.randrange(24, 31))).decode(),
    # dash-grouped keys and UUIDs (review 6130024346 M1): app passwords, licence / product keys
    lambda: "-".join(_rand(string.ascii_lowercase, 4) for _ in range(4)),
    lambda: "-".join(_rand(string.ascii_lowercase + string.digits, 4) for _ in range(4)),
    lambda: "-".join(_rand(string.ascii_uppercase + string.digits, 5) for _ in range(5)),
    lambda: "-".join(_rand("0123456789abcdef", 4) for _ in range(4)),
    lambda: "-".join(_rand(string.ascii_lowercase + string.digits, 6) for _ in range(3)),
    lambda: str(uuid.UUID(int=_RNG.getrandbits(128), version=4)),
])
def test_random_keys_are_never_read_as_names(make):
    """The wider name grammar does not let keys through: 500 samples of each shape (hex of any length, mixed-case
    keys of 32 or more characters, base64), as a subscript key, a setting name and (when it can be a code token,
    no ``+`` or ``/``) a bare argument."""
    for _ in range(500):
        key = make()
        bare = ("pick({v})",) if set(key) <= set(_ALNUM + "-_") else ()
        for shape in ('MODELS["{v}"]', 'os.getenv("{v}")', *bare):
            out = snippet_text(shape.replace("{v}", key))
            assert _clean(key, out), out


def test_short_mixed_case_keys_are_rarely_read_as_names():
    """A 16-character mixed-case random run can spell camelCase words by chance; the grammar keeps that rare
    (about 1%, the same order as before #516's follow-up: the measured rates are in the PR)."""
    from aibom.scan.parsers.code_text import _plain_identifier

    rng = random.Random(16)
    hits = sum(_plain_identifier(_rand_with(rng, _ALNUM, 16)) for _ in range(5000))
    assert hits < 5000 * 0.02, hits


def _rand_with(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def test_masking_stays_idempotent():
    for expr in (f"pick(base + /{_hex(10)}\\.{_hex(10)}/.source)", f'cfg.get("{_hex(14)}.{_hex(14)}")',
                 'MODELS["gpt-4o-mini-2024-07-18"]', "x++ / 2", f"a /* {_hex(20)} */ / 2"):
        once = snippet_text(expr)
        assert snippet_text(once) == once, (expr, once)
