# ruff: noqa: E501 - probe sources are kept on one line each
"""Review 6130024346 of #519: key shapes the wider name grammar let through, and dotted names masked by mistake.

- M1: with ``-`` a name separator, a dash-grouped key (``nowa-cxph-gehy-cpzd``, ``K3P9X-...``, a UUID) was kept as a
  setting name or a subscript key. Three or more ``-`` groups of 4+ characters all of one length, or a UUID, is a
  key, never a name.
- m1 / n1: runs of 8 to 15 characters were never checked: ``if (ok) /<hex12>.<hex12>/.test(s)`` and a bare
  ``eyJ…`` member chain reached the snippet. A run of 8+ characters with an 8+ hex run that mixes digits and letters,
  or that starts a known credential format, is masked; so is a bare number of 12+ digits (n2).
- m2: a single-case letter run of 16+ characters (``KBDKQAENNKGPFZIPYXGY``) was always a name. Unless it reads like
  words (enough vowels, no long consonant run, few rare letters) it is a key; ``INTERNATIONALIZATION`` and ``azureopenaideployment``
  still read.
- m3: ``models.AutoModelForCausalLM``, ``Embedding.ModelName``, ``openai.gpt4oDeployment`` and
  ``Llama-3.1-8B-Instruct`` read unmasked again.

Every value below is generated when the test runs (seeded); none is a real credential.
"""

from __future__ import annotations

import json
import random
import string
import uuid

import pytest

from aibom.integrations.devsecshield import scan_to_devsecshield
from aibom.scan.parsers.code_text import snippet_text

LO, UP, DG = string.ascii_lowercase, string.ascii_uppercase, string.digits
HEX = "0123456789abcdef"


def _frags(value: str, size: int = 8) -> set[str]:
    return {value[i : i + size] for i in range(len(value) - size + 1)
            if all(c.isalnum() or c in "_-" for c in value[i : i + size])}


def _clean(value: str, text: str) -> bool:
    return not any(f in text for f in _frags(value))


def _rs(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


GROUPED = {
    "4x4 lower letters": lambda r: "-".join(_rs(r, LO, 4) for _ in range(4)),
    "4x4 lower alnum": lambda r: "-".join(_rs(r, LO + DG, 4) for _ in range(4)),
    "4x4 upper alnum": lambda r: "-".join(_rs(r, UP + DG, 4) for _ in range(4)),
    "5x5 upper alnum": lambda r: "-".join(_rs(r, UP + DG, 5) for _ in range(5)),
    "4x4 hex": lambda r: "-".join(_rs(r, HEX, 4) for _ in range(4)),
    "3x6 lower alnum": lambda r: "-".join(_rs(r, LO + DG, 6) for _ in range(3)),
    "uuid": lambda r: str(uuid.UUID(int=r.getrandbits(128), version=4)),
    "UUID": lambda r: str(uuid.UUID(int=r.getrandbits(128), version=4)).upper(),
}


@pytest.mark.parametrize("fmt", sorted(GROUPED))
@pytest.mark.parametrize("shape", ['os.getenv("{v}")', 'M["{v}"]'])
def test_a_dash_grouped_key_is_never_a_name(fmt, shape):
    rng = random.Random(fmt)
    for _ in range(500):
        key = GROUPED[fmt](rng)
        out = snippet_text(shape.replace("{v}", key))
        assert _clean(key, out), out


def test_the_app_password_shape_is_clean_in_every_output(tmp_path):
    rng = random.Random(1)
    key = GROUPED["4x4 lower letters"](rng)
    (tmp_path / "app.py").write_text(f'import os\nfrom langchain_openai import ChatOpenAI\nllm = ChatOpenAI(model=os.getenv("{key}"))\n')
    assert _clean(key, json.dumps(scan_to_devsecshield(str(tmp_path), level=4), default=str))


# ---- m1 / n1 / n2: runs of 8 to 15 characters -------------------------------------------------------------
def test_a_regex_after_a_paren_has_no_hex_piece():
    rng = random.Random(2)
    for _ in range(200):
        k = f"{_rs(rng, HEX, 6)}{rng.choice(DG)}{rng.choice('abcdef')}{_rs(rng, HEX, 4)}"
        j = f"{_rs(rng, HEX, 10)}{rng.choice(DG)}{rng.choice('abcdef')}"
        out = snippet_text(f"(() => {{ if (ok) /{k}.{j}/.test(s); return m; }})()")
        assert _clean(k, out) and _clean(j, out), out


@pytest.mark.parametrize("token", ["eyJ{a}.eyJ{b}", "sk_live_{a}", "pk_test_{a}", "rk_live_{a}", "ghp_{a}", "glpat-{a}", "hf_{a}{b}",
                                   "xoxb-{a}", "AKIA{u}", "AIza{a}"])
def test_a_short_run_that_starts_a_credential_format_is_masked(token):
    rng = random.Random(token)
    for _ in range(50):
        value = token.format(a=_rs(rng, LO + UP + DG, 9), b=_rs(rng, LO + UP + DG, 9), u=_rs(rng, UP + DG, 10))
        out = snippet_text(f"pick({value})")
        assert _clean(value, out), out


def test_a_bare_long_number_is_masked():
    rng = random.Random(3)
    for n in (12, 13, 15):
        value = rng.choice("123456789") + _rs(rng, DG, n - 1)
        assert snippet_text(f"pick({value})") == "pick(…)"


@pytest.mark.parametrize("expr", ["tokens / 2", "pick(a, 4096)", "max_tokens=128000", "ts > 1700000000", "sha256(x)",
                                  "base64.b64decode(s)", "x.deadbeef", "pick(a / b)", "model_v20240101"])
def test_short_runs_that_are_code_stay(expr):
    assert snippet_text(expr) == expr


# ---- m2: single-case letter runs --------------------------------------------------------------------------
@pytest.mark.parametrize("alphabet", [LO, UP])
@pytest.mark.parametrize("shape", ['M["{v}"]', 'os.getenv("{v}")', "pick({v})"])
def test_a_random_single_case_letter_run_is_rarely_a_name(alphabet, shape):
    """Was kept every time; now about 2% (a vowel, consonant-run and rare-letter test: real names of 16+ single-case letters
    nearly always have a ``_``; the ≤1% target needs a word model, see the PR)."""
    rng = random.Random(alphabet + shape)
    kept = 0
    for _ in range(1000):
        key = _rs(rng, alphabet, rng.randrange(16, 33))
        kept += not _clean(key, snippet_text(shape.replace("{v}", key)))
    assert kept <= 40, kept


@pytest.mark.parametrize("name", [
    "INTERNATIONALIZATION", "azureopenaideployment", "sentencetransformers", "OPENAI_API_KEY", "AZURE_OPENAI_DEPLOYMENT",
    "ANTHROPIC_API_KEY", "HUGGINGFACEHUB_API_TOKEN", "LANGCHAIN_TRACING_V2", "textembeddingadaversion",
    "GOOGLE_APPLICATION_CREDENTIALS", "AUTHENTICATIONPROVIDER", "embeddingmodelname", "promptengineering", "weaviateclusterurl", "maxcompletiontokens",
])
def test_long_single_case_names_still_read(name):
    for shape in ("os.getenv(\"{v}\")", 'M["{v}"]', "pick({v})"):
        expr = shape.replace("{v}", name)
        assert snippet_text(expr) == expr


# ---- m3: dotted names and version ids ---------------------------------------------------------------------
@pytest.mark.parametrize("name", [
    'cfg.get("models.AutoModelForCausalLM")', 'CONFIG["Embedding.ModelName"]', 'cfg["openai.gpt4oDeployment"]',
    'MODELS["Llama-3.1-8B-Instruct"]', 'MODELS["Qwen2.5-7B-Instruct"]', 'M["meta.Llama3Instruct"]',
    'cfg["hf.meta-llama.Llama-3.1-8B"]',
])
def test_m3_dotted_names_read(name):
    assert snippet_text(name) == name


def test_the_earlier_names_still_read():
    for name in ('MODELS["gpt-4o-mini-2024-07-18"]', 'CFG["claude-3-5-sonnet-20241022"]', 'MODELS["mistral-large-latest"]',
                 'MODELS["text-embedding-3-large"]', 'cfg.get("models.chat-primary")', "AutoModelForSeq2SeqLM.from_pretrained(name)",
                 "client.chat.completions.create(model=deployment_name_gpt4o)", 'os.getenv("AZURE_OPENAI_DEPLOYMENT_2024")'):
        assert snippet_text(name) == name


def test_a_dotted_b64url_key_with_camel_parts_is_still_masked():
    rng = random.Random(12)
    alphabet = LO + UP + DG + "-_"
    for _ in range(500):
        k = _rs(rng, alphabet, 16)
        out = snippet_text(f'M["{k[:8]}.{k[8:]}"]')
        assert _clean(k, out), out
