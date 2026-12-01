# ruff: noqa: E501 - probe sources are kept on one line each
"""Review 6108008689 of #498 (D5 AI BOM): nothing a repository holds as a credential
may be copied into the AI BOM outputs.

B1a the Ollama "endpoint unknown" row's ``service:endpoint_default`` and
    ``service:endpoint_candidates`` hold ``scheme://host[:port]`` only: never the
    URL's user part, path, query or fragment;
B1b a call-site snippet (``results[].snippet``, ``discovery:snippet`` in CycloneDX
    and SPDX, the compliance evidence) never holds a string VALUE of the scanned
    code: the model argument ends where it ends in the code (a bracket inside a
    string does not move it), and every string literal is masked before the cut,
    except a NAME (a subscript key, the setting a getter reads);
m-a a LiteLLM call with a literal loopback ``api_base`` is served by the local
    server the scan lists, never "AI endpoint (endpoint unknown)".

Every value below is generated when the test runs; none is a real credential.
"""

from __future__ import annotations

import json
import pathlib
import secrets
import string

import pytest

from aibom.integrations.devsecshield import scan_to_devsecshield
from aibom.model.result import REL_SERVED_BY
from aibom.scan.parsers.code_text import MASKED, snippet_text
from aibom.scan.pipeline import scan_repo
from aibom.scan.scanners.net_env_scan import _endpoint_only, _split_url

_ALNUM = string.ascii_letters + string.digits


def _fake(n: int = 24) -> str:
    """A throwaway value: random, identifier-shaped and short, so a rule that keeps
    "short identifier-like" literals by shape alone would let it through."""
    return "Zq" + "".join(secrets.choice(_ALNUM) for _ in range(n - 2))


def _fake_key() -> str:
    return "sk" + "-" + _fake(30)


def _write(tmp_path: pathlib.Path, files: dict[str, str]) -> pathlib.Path:
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return tmp_path


def _windows(value: str, size: int = 8) -> list[str]:
    """Every ``size``-character fragment of ``value`` (a leaked prefix counts)."""
    body = value.split("-", 1)[-1]  # "sk-" itself is no secret
    return [body[i : i + size] for i in range(len(body) - size + 1)]


def _assert_absent(value: str, text: str, where: str) -> None:
    flat = "".join(text.split())
    hit = next((w for w in _windows(value) if w in flat), None)
    assert hit is None, f"{where}: a fragment of the value reached the output"


def _outputs(payload: dict) -> dict[str, str]:
    return {
        "results": json.dumps(payload["results"], default=str),
        "snippets": json.dumps([r.get("snippet") for r in payload["results"]]),
        "cyclonedx": json.dumps(payload["ai_bom_json"], default=str),
        "spdx": json.dumps(payload["ai_bom_spdx"], default=str),
        "compliance": json.dumps(payload["ai_bom_compliance"], default=str),
        "everything": json.dumps(payload, default=str),
    }


def _scan_clean(tmp_path: pathlib.Path, files: dict[str, str], *values: str) -> dict:
    payload = scan_to_devsecshield(str(_write(tmp_path, files)), level=4)
    for where, text in _outputs(payload).items():
        for value in values:
            _assert_absent(value, text, where)
    return payload


def _props(payload: dict, name: str) -> dict[str, str]:
    comps = payload["ai_bom_json"].get("components", []) + payload["ai_bom_json"].get(
        "services", [])
    comp = next(c for c in comps if c.get("name") == name)
    return {p["name"]: p["value"] for p in comp.get("properties", [])}


_OLLAMA_ENV = (
    'import ollama, os\nc = ollama.Client(host=os.environ["OLLAMA_HOST"])\n'
    'c.chat(model="phi3:mini", messages=[])\n'
)
_UNKNOWN = "Ollama server (endpoint unknown)"


# --------------------------------------------------------------------------- B1a


def test_conflicting_env_files_list_hosts_only(tmp_path):
    pw = _fake()
    payload = _scan_clean(tmp_path, {
        "app.py": _OLLAMA_ENV,
        ".env": f"OLLAMA_HOST=http://root:{pw}@10.0.0.5:11434\n",
        ".env.prod": "OLLAMA_HOST=http://ollama.prod.example:11434\n",
    }, pw)
    props = _props(payload, _UNKNOWN)
    assert props["service:endpoint_basis"] == "conflicting"
    assert props["service:endpoint_candidates"] == (
        "http://10.0.0.5:11434, http://ollama.prod.example:11434")


def test_conflicting_compose_and_env_list_hosts_only(tmp_path):
    pw = _fake()
    payload = _scan_clean(tmp_path, {
        "app.py": _OLLAMA_ENV,
        ".env": "OLLAMA_HOST=http://10.0.0.5:11434\n",
        "docker-compose.yml": (
            "services:\n  app:\n    build: .\n    environment:\n"
            f"      OLLAMA_HOST: http://admin:{pw}@ollama:11434\n"),
    }, pw)
    assert _props(payload, _UNKNOWN)["service:endpoint_candidates"] == (
        "http://10.0.0.5:11434, http://ollama:11434")


@pytest.mark.parametrize("tail", ["/?token={v}", "?token={v}", "/v1/{v}", "#{v}", "/x?a=1&key={v}#f"])
def test_a_token_in_the_path_query_or_fragment_is_dropped(tmp_path, tail):
    tok = _fake()
    payload = _scan_clean(tmp_path, {
        "app.py": _OLLAMA_ENV,
        ".env": "OLLAMA_HOST=https://ollama.example.com" + tail.format(v=tok) + "\n",
        ".env.prod": "OLLAMA_HOST=http://ollama.prod.example:11434\n",
    }, tok)
    assert _props(payload, _UNKNOWN)["service:endpoint_candidates"] == (
        "https://ollama.example.com, http://ollama.prod.example:11434")


def test_a_code_default_keeps_host_and_port_only(tmp_path):
    pw = _fake()
    payload = _scan_clean(tmp_path, {"app.py": (
        "import ollama, os\n"
        f'c = ollama.Client(host=os.getenv("OLLAMA_HOST", "http://root:{pw}@10.0.0.5:11434"))\n'
        'c.chat(model="phi3:mini", messages=[])\n')}, pw)
    props = _props(payload, _UNKNOWN)
    assert props["service:endpoint_basis"] == "unknown"
    assert props["service:endpoint_default"] == "http://10.0.0.5:11434"


def test_an_example_file_default_keeps_host_and_port_only(tmp_path):
    pw = _fake()
    payload = _scan_clean(tmp_path, {
        "app.py": _OLLAMA_ENV,
        ".env.example": f"OLLAMA_HOST=http://root:{pw}@10.0.0.5:11434\n",
    }, pw)
    assert _props(payload, _UNKNOWN)["service:endpoint_default"] == "http://10.0.0.5:11434"


def test_a_default_that_is_no_host_is_not_shown(tmp_path):
    value = _fake() + "!" + _fake()
    payload = _scan_clean(tmp_path, {"app.py": (
        "import ollama, os\n"
        f'c = ollama.Client(host=os.getenv("OLLAMA_HOST", "{value}"))\n'
        'c.chat(model="phi3:mini", messages=[])\n')}, value)
    assert "service:endpoint_default" not in _props(payload, _UNKNOWN)


@pytest.mark.parametrize("files", [
    {".env": "OLLAMA_HOST=http://root:{v}@10.0.0.5:11434\n"},
    {".env": "OLLAMA_HOST=http://10.0.0.5:11434?token={v}\n"},
    {"docker-compose.yml": "services:\n  app:\n    build: .\n    environment:\n      OLLAMA_HOST: http://admin:{v}@10.0.0.5:11434\n"},
])
def test_a_single_unambiguous_host_stays_clean(tmp_path, files):
    pw = _fake()
    payload = _scan_clean(
        tmp_path,
        {"app.py": _OLLAMA_ENV, **{k: b.replace("{v}", pw) for k, b in files.items()}},
        pw)
    names = {c.get("name") for c in payload["ai_bom_json"].get("components", [])
             + payload["ai_bom_json"].get("services", [])}
    assert _UNKNOWN not in names
    assert _props(payload, "Ollama server (10.0.0.5:11434)")["service:endpoint"] == (
        "http://10.0.0.5:11434")


def test_endpoint_only_and_split_url_units():
    pw = _fake()
    assert _endpoint_only(f"http://u:{pw}@h.example:11434/p?q={pw}#{pw}") == "http://h.example:11434"
    assert _endpoint_only("0.0.0.0:11434") == "0.0.0.0:11434"
    assert _endpoint_only("HTTPS://Ollama.Example.com") == "https://ollama.example.com"
    assert _endpoint_only("http://[::1]:11434/api") == "http://[::1]:11434"
    assert _endpoint_only(pw + " " + pw) is None
    assert _endpoint_only(f"http://user:{pw[:6]}/{pw[6:]}@host:1") in (None, "http://user")
    assert _split_url(f"https://h.example?token={pw}") == ("h.example", None)
    assert _split_url(f"https://u:{pw}@h.example:8443/v1/x") == ("h.example:8443", "/v1/x")
    assert _split_url("http://h.example/") == ("h.example", None)


# --------------------------------------------------------------------------- B1b

_LC = "from langchain_openai import ChatOpenAI\n"


def test_a_key_inside_the_model_expression_is_masked(tmp_path):
    key = _fake_key()
    payload = _scan_clean(tmp_path, {"app.py": _LC + f'llm = ChatOpenAI(model=pick(key="{key}"))\n'}, key)
    snippets = [r["snippet"] for r in payload["results"] if r.get("snippet")]
    assert any(f'pick(key="{MASKED}")' in s for s in snippets), snippets


def test_a_getenv_default_literal_is_masked_and_the_setting_name_kept(tmp_path):
    value = _fake()
    payload = _scan_clean(tmp_path, {"app.py": _LC + f'import os\nllm = ChatOpenAI(model=os.getenv("MODEL", "{value}"))\n'}, value)
    snippets = [r["snippet"] for r in payload["results"] if r.get("snippet")]
    assert any(f'os.getenv("MODEL", "{MASKED}")' in s for s in snippets), snippets
    assert "MODEL" in json.dumps(payload["ai_bom_json"])  # model:config_keys still names it


def test_a_literal_in_a_conditional_subscript_is_masked(tmp_path):
    value = _fake()
    _scan_clean(tmp_path, {"app.py": (
        _LC + 'M = {"a": "gpt-4o", "b": "gpt-4o-mini"}\n'
        f'def f(k):\n    return ChatOpenAI(model=M[k if k != "{value}" else "b"])\n')}, value)


def test_a_js_fallback_literal_is_masked(tmp_path):
    value = _fake()
    payload = _scan_clean(tmp_path, {"a.ts": (
        'import { ChatOpenAI } from "@langchain/openai";\n'
        f'const llm = new ChatOpenAI({{ model: process.env.MODEL ?? "{value}" }});\n')}, value)
    snippets = [r["snippet"] for r in payload["results"] if r.get("snippet")]
    assert any("process.env.MODEL" in s and MASKED in s for s in snippets), snippets


def test_a_bracket_inside_a_string_does_not_pull_in_the_next_argument(tmp_path):
    key = _fake_key()
    payload = _scan_clean(tmp_path, {"app.py": _LC + f'llm = ChatOpenAI(model=NAMES["tier (a"], api_key="{key}")\n'}, key)
    snippets = [r["snippet"] for r in payload["results"] if r.get("snippet")]
    assert snippets and all("api_key" not in s for s in snippets), snippets
    assert any(s.startswith("ChatOpenAI(model=NAMES[") for s in snippets), snippets


@pytest.mark.parametrize("call", [
    'litellm.completion(model=O[c if c != "{v}" else "a"], messages=[])',
    'litellm.completion(model=O.get(c, "{v}"), messages=[])',
    'litellm.completion(model=O["a, (b"], api_key="{v}", messages=[])',
    'litellm.completion(model=os.environ.get("LLM") or "{v}", api_key="{v}", messages=[])',
    'litellm.completion(model=f"{{prefix}}/{v}", messages=[])',
])
def test_lookup_and_sdk_call_snippets_hold_no_literal(tmp_path, call):
    value = _fake()
    _scan_clean(tmp_path, {"app.py": (
        'import litellm, os\nO = {"a": "phi3:mini", "b": "gpt-4o"}\n'
        "def f(c, prefix):\n    return " + call.replace("{v}", value) + "\n")}, value)


def test_readable_names_stay_in_the_snippet(tmp_path):
    payload = scan_to_devsecshield(str(_write(tmp_path, {"app.py": (
        _LC + "class S:\n    def a(self):\n"
        '        return ChatOpenAI(model=self.config["model"], api_key=self.config["api_key"])\n'
        '    def b(self):\n        return ChatOpenAI(model=os.environ["CHAT_MODEL"])\n')})), level=4)
    text = json.dumps([r.get("snippet") for r in payload["results"]])
    assert 'model=self.config[\\"model\\"]' in text
    assert 'model=os.environ[\\"CHAT_MODEL\\"]' in text
    assert "api_key" not in text


def test_snippet_text_units():
    value = _fake()
    key = _fake_key()
    assert snippet_text('self.config["model"]') == 'self.config["model"]'
    assert snippet_text('OPTIONS["fast"]') == 'OPTIONS["fast"]'
    assert snippet_text("settings.MODEL") == "settings.MODEL"
    assert snippet_text("`${cfg.model}`") == "`${cfg.model}`"
    assert snippet_text(f'pick("{value}")') == f'pick("{MASKED}")'
    assert snippet_text(f'CFG["{key}"]') == f'CFG["{MASKED}"]'  # a credential shape is no name
    # a template keeps its fields and text too short to be a credential
    assert snippet_text('f"gpt-{v}"') == 'f"gpt-{v}"'
    assert snippet_text("`gpt-${v}`") == "`gpt-${v}`"
    assert snippet_text(f"`{value}-${{x}}`") == f"`{MASKED}${{x}}`"
    assert snippet_text(f'f"{{prefix}}/{value}"') == f'f"{{prefix}}{MASKED}"'
    for nested in (f'f"{{pick("{value}")}}"', f'f"{{d["{value}"]}}-x"',
                   f'`${{pick("{value}")}}`', f'f"{{x}}" + "{value}"'):
        assert not any(w in snippet_text(nested) for w in _windows(value)), nested
    # the cut comes after the masking; a literal it leaves open is masked too
    long_ = snippet_text(f'lookup(first_argument_name, second_argument_name, third)["{value}')
    assert not any(w in long_ for w in _windows(value))
    cut = snippet_text("a" * 52 + f'["{value[:6]}"]["{value}"]')
    assert not any(w in cut for w in _windows(value, 6))
    for expr in (f'os.getenv("MODEL", "{value}")', f'M[k if k != "{value}" else "b"]',
                 f'x("{value}', "it's", '""', f"'''{value}'''", f'f"{{a}}{value}{{b}}"',
                 f'f"{{pick("{value}")}}"', f"`a${{`{value}`}}b`"):
        once = snippet_text(expr)
        assert snippet_text(once) == once
        assert not any(w in once for w in _windows(value))


# --------------------------------------------------------------------------- m-a

_LITELLM = 'import litellm\nlitellm.completion(model="Llama-3.3-70B-Instruct", {arg}messages=[])\n'


def _served(result, name: str) -> list[str]:
    model = next(c for c in result.components if c.kind == "model" and c.name == name)
    return [s.name for s in result.neighbors(model.bom_ref, REL_SERVED_BY)]


def test_a_literal_loopback_api_base_links_the_local_server(tmp_path):
    root = _write(tmp_path, {"app.py": _LITELLM.format(arg='api_base="http://localhost:8000/v1", ')})
    result = scan_repo(root, level=4)
    assert _served(result, "Llama-3.3-70B-Instruct") == ["Local inference (:8000)"]
    assert "AI endpoint (endpoint unknown)" not in {c.name for c in result.components}
    rows = {r["component_name"]: r["component_type"]
            for r in scan_to_devsecshield(str(root), level=4)["results"]}
    assert rows["Llama-3.3-70B-Instruct"] == "self_hosted_model"
    assert rows["Local inference (:8000)"] == "local_model_server"
    assert "external_provider" not in rows.values()


def test_an_unroutable_model_still_runs_at_the_unknown_endpoint(tmp_path):
    root = _write(tmp_path, {"app.py": _LITELLM.format(arg="")})
    result = scan_repo(root, level=4)
    assert _served(result, "Llama-3.3-70B-Instruct") == ["AI endpoint (endpoint unknown)"]
    payload = scan_to_devsecshield(str(root), level=4)
    rows = {r["component_name"]: r["component_type"] for r in payload["results"]}
    assert rows["Llama-3.3-70B-Instruct"] == "external_provider"
    checks = {r["id"]: r for fw in payload["ai_bom_compliance"].values() if isinstance(fw, dict)
              for r in fw.get("requirements", [])}
    for check in ("FREEAI-19-1", "GV-2"):
        assert checks[check]["verdict"] == "not_bom_evidenceable"  # needs information
        assert checks[check]["evidence"].startswith("1 served model(s)")


def test_a_literal_remote_api_base_still_links_its_gateway(tmp_path):
    root = _write(tmp_path, {"app.py": _LITELLM.format(arg='api_base="http://vllm.internal:8000/v1", ')})
    assert _served(scan_repo(root, level=4), "Llama-3.3-70B-Instruct") == ["AI gateway (vllm.internal:8000)"]
