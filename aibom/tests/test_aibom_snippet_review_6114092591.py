# ruff: noqa: E501 - probe sources are kept on one line each
"""Review 6114092591 (m3): a JavaScript regex literal in the model expression reached the call-site snippet.

``model: pick(/sk-<value>/)`` produced the snippet ``OpenAI create(model=pick(/sk-<value>…`` in ``results``,
CycloneDX, SPDX, the PDF and the evidence pack: ``code_text._mask_literals`` masked only quoted literals. Now:

- a ``/…/flags`` regex literal (after ``(``, ``,``, ``=``, ``:``, ``?``, ``[``, ``!``, ``&``, ``|``, ``{``, ``;`` or
  at the start) reads ``/…/flags``;
- any run of 16 or more token characters (``[A-Za-z0-9_-]``) that is not a plain identifier is masked, so no 8+
  character fragment of a key reaches a snippet whatever literal shape carries it (a subscript key or a setting
  name that looks like a key included, leak3 of review 6114092591);
- names stay readable: ``self.config["model"]``, ``os.environ["OPENAI_API_KEY_SECONDARY"]``,
  ``AutoModelForCausalLM.from_pretrained``.

Every value below is generated when the test runs; none is a real credential.
"""

from __future__ import annotations

import json
import pathlib
import secrets
import string

import pytest

from aibom.integrations.devsecshield import scan_to_devsecshield
from aibom.scan.parsers.code_text import MASKED, snippet_text

_ALNUM = string.ascii_letters + string.digits


def _fake(n: int = 24) -> str:
    return "Zq" + "".join(secrets.choice(_ALNUM) for _ in range(n - 2))


def _hex(n: int = 24) -> str:
    return "Zq" + secrets.token_hex(n // 2)[: n - 2]


def _windows(value: str, size: int = 8) -> list[str]:
    body = value.split("-", 1)[-1]
    return [body[i : i + size] for i in range(len(body) - size + 1)]


def _clean(value: str, text: str) -> bool:
    flat = "".join(text.split())
    return not any(w in flat for w in _windows(value))


def _scan(tmp_path: pathlib.Path, files: dict[str, str]) -> dict:
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return scan_to_devsecshield(str(tmp_path), level=4)


_TS = 'import OpenAI from "openai";\nconst c = new OpenAI();\n'
_LC = "from langchain_openai import ChatOpenAI\n"


@pytest.mark.parametrize("expr", [
    "pick(/sk-{v}/)",
    "pick(/sk-{v}/gi)",
    "pick(x, /{v}/)",
    "cfg.model ?? /{v}/.source",
    "pick({{ re: /a[/]{v}/ }})",
    "pick(/{v}",  # cut before its end
])
def test_a_js_regex_literal_is_masked(expr):
    value = _fake(30)
    out = snippet_text(expr.replace("{v}", value).replace("{{", "{").replace("}}", "}"))
    assert _clean(value, out), out
    assert MASKED in out, out


def test_a_regex_literal_reads_as_a_masked_regex():
    value = _fake(30)
    assert snippet_text(f"pick(/sk-{value}/gi)") == f"pick(/{MASKED}/gi)"


def test_division_is_not_a_regex():
    assert snippet_text("tokens / 2") == "tokens / 2"
    assert snippet_text("pick(a / b, c)") == "pick(a / b, c)"
    assert snippet_text("x[0] / y") == "x[0] / y"


def test_the_js_regex_case_is_clean_in_every_output(tmp_path):
    value = _fake(30)
    payload = _scan(tmp_path, {"a.ts": _TS + f"await c.chat.completions.create({{ model: pick(/sk-{value}/), messages: [] }});\n"})
    assert _clean(value, json.dumps(payload, default=str))
    snippets = [r.get("snippet") or "" for r in payload["results"]]
    assert any(f"pick(/{MASKED}/)" in s for s in snippets), snippets


@pytest.mark.parametrize("make", [_fake, _hex])
@pytest.mark.parametrize("shape", ['MODELS["{v}"]', 'os.getenv("{v}")', "pick({v})", "f({v}-x)"])
def test_a_long_key_like_run_is_masked_whatever_carries_it(make, shape):
    value = make(26)
    out = snippet_text(shape.replace("{v}", value))
    assert _clean(value, out), out


@pytest.mark.parametrize("shape", ['ChatOpenAI(model=MODELS["{v}"])', 'ChatOpenAI(model=os.getenv("{v}"))'])
def test_leak3_name_shapes_are_clean_in_every_output(tmp_path, shape):
    value = _hex(26)
    payload = _scan(tmp_path, {"app.py": _LC + ("import os\n" if "getenv" in shape else "") + "llm = " + shape.replace("{v}", value) + "\n"})
    assert _clean(value, json.dumps(payload, default=str))


@pytest.mark.parametrize("name", [
    'self.config["model"]',
    'self.config["default_model_name"]',
    'os.environ["OPENAI_API_KEY_SECONDARY"]',
    'os.getenv("AZURE_OPENAI_DEPLOYMENT")',
    "AutoModelForCausalLM.from_pretrained(path)",
    "ChatGoogleGenerativeAI(model=settings.chat_model_name)",
    "text_embedding_3_large",
    "getOpenAICallback()",
    "`${cfg.model}`",
    "settings.MODEL",
])
def test_names_stay_readable(name):
    assert snippet_text(name) == name


def test_masking_is_idempotent():
    value = _fake(30)
    for expr in (f"pick(/sk-{value}/gi)", f'MODELS["{_hex(26)}"]', f"pick(/{value}", "tokens / 2",
                 'self.config["model"]', f"x = /{value}/; y"):
        once = snippet_text(expr)
        assert snippet_text(once) == once, (expr, once)
