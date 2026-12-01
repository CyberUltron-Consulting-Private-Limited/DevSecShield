# ruff: noqa: E501 - probe sources are kept on one line each
"""Follow-up to review 6066860842 of #498 (D5 AI BOM): what the fixes of that review
left wrong, found by re-running the reviewer's probes and their neighbours.

m1 the vendored-code rule drops only code that is plainly third-party
   (``third_party/``, ``vendor/`` …). A first-party library of a monorepo
   (``libs/<pkg>/`` with its own manifest, as in Nx or uv workspaces) and an
   application module named ``external`` keep their models and services;
m3 "a set of one is that model" holds only when the lookup can give nothing else:
   a dict that also holds values the scan does not recognise stays a run-time
   choice, never an identified model; keys after the run-time key are followed
   (``CFG[env]["model"]``), so sibling values are never candidates.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from aibom.model.result import REL_SERVED_BY
from aibom.scan.pipeline import scan_repo


def _scan(tmp_path, files: dict[str, str]):
    for rel, body in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return scan_repo(pathlib.Path(tmp_path), level=4)


def _models(result) -> dict:
    return {c.name: c for c in result.components if c.kind == "model"}


def _in_use(result) -> set[str]:
    return {n for n, c in _models(result).items()
            if (c.properties or {}).get("model:reference_type") not in ("catalog", "test")}


def _choices(result) -> list:
    return [c for c in result.components if c.kind == "model"
            and (c.properties or {}).get("model:selection") == "candidates"]


def _served(result, name: str) -> list[str]:
    model = _models(result)[name]
    by_ref = {c.bom_ref: c for c in result.components}
    return [by_ref[e.dst].name for e in result.edges
            if e.src == model.bom_ref and e.rel == REL_SERVED_BY]


# --------------------------------------------------------------------------- m1


_OPENAI_TS = ('import OpenAI from "openai";\nconst c = new OpenAI();\n'
              'await c.chat.completions.create({model: "gpt-4o", messages: []});\n')
_OPENAI_PY = ("from openai import OpenAI\nc = OpenAI()\n"
              'c.chat.completions.create(model="gpt-4o", messages=[])\n')


@pytest.mark.parametrize("files", [
    {"libs/ai/package.json": '{"name": "@acme/ai"}\n', "libs/ai/src/client.ts": _OPENAI_TS,
     "apps/web/package.json": '{"name": "web"}\n', "apps/web/index.ts": 'import "@acme/ai";\n'},
    {"libs/core/pyproject.toml": '[project]\nname = "core"\n', "libs/core/core/llm.py": _OPENAI_PY},
    {"lib/llm/setup.py": "from setuptools import setup\nsetup()\n", "lib/llm/llm/client.py": _OPENAI_PY},
    {"app/external/llm.py": _OPENAI_PY, "app/main.py": "from app.external.llm import c\n"},
    {"src/extern/llm.py": _OPENAI_PY},
], ids=["nx-libs-ts", "libs-py", "lib-py", "app-external", "src-extern"])
def test_a_first_party_library_keeps_its_models_and_services(tmp_path, files) -> None:
    result = _scan(tmp_path, files)
    assert _in_use(result) == {"gpt-4o"}
    assert _served(result, "gpt-4o") == ["OpenAI API"]


def test_a_first_party_library_keeps_its_ollama_model_and_server(tmp_path) -> None:
    result = _scan(tmp_path, {
        "libs/core/pyproject.toml": '[project]\nname = "core"\n',
        "libs/core/core/llm.py": 'import ollama\nollama.chat(model="llama3.1:8b", messages=[])\n',
    })
    assert _in_use(result) == {"llama3.1:8b"}
    assert _served(result, "llama3.1:8b") == ["Ollama (local)"]


@pytest.mark.parametrize("folder", ["third_party", "third-party", "vendor", "vendored", "pkg/_vendor"])
def test_plainly_third_party_code_is_still_no_inventory(tmp_path, folder) -> None:
    result = _scan(tmp_path, {
        "app.py": "X = 1\n",
        f"{folder}/oc/client.py": "import ollama\n\ndef chat():\n    return ollama.chat(model='x', messages=[])\n",
        f"{folder}/oa/client.py": _OPENAI_PY,
    })
    assert not _models(result)
    assert not [c for c in result.components if "Ollama" in c.name or "OpenAI" in c.name]


# --------------------------------------------------------------------------- m3


def test_a_dict_with_values_the_scan_does_not_recognise_is_not_one_model(tmp_path) -> None:
    result = _scan(tmp_path, {"app.py": (
        "import ollama, sys\n"
        'OPTIONS = {"a": "my-custom-model", "b": "acme/internal-llm", "c": "phi3:mini"}\n'
        "ollama.chat(model=OPTIONS[sys.argv[1]], messages=[])\n"
    )})
    (entry,) = _choices(result)
    props = entry.properties or {}
    assert props["model:identified"] == "false"
    assert json.loads(props["model:candidates"]) == [{"name": "phi3:mini", "provider": "Ollama"}]
    reason = props["model:unidentified_reason"]
    assert "1 candidates" not in reason and "does not recognise" in reason
    assert "phi3:mini" not in _in_use(result)


def test_a_dict_with_an_unreadable_value_is_not_one_model(tmp_path) -> None:
    result = _scan(tmp_path, {"app.py": (
        "import ollama, os, sys\n"
        'OPTIONS = {"a": os.environ["MODEL"], "c": "phi3:mini"}\n'
        "ollama.chat(model=OPTIONS[sys.argv[1]], messages=[])\n"
    )})
    assert len(_choices(result)) == 1
    assert "phi3:mini" not in _in_use(result)


def test_a_dict_with_a_spread_is_not_one_model(tmp_path) -> None:
    result = _scan(tmp_path, {"app.py": (
        "import ollama, sys\nfrom extra import MORE\n"
        'OPTIONS = {**MORE, "c": "phi3:mini"}\n'
        "ollama.chat(model=OPTIONS[sys.argv[1]], messages=[])\n"
    )})
    assert len(_choices(result)) == 1
    assert "phi3:mini" not in _in_use(result)


_NESTED = ('CFG = {"dev": {"model": "phi3:mini", "fallback": "gpt-4o", "url": "http://a"},\n'
           '       "prod": {"model": "%s", "fallback": "gpt-4o", "url": "http://b"}}\n')


def test_keys_after_the_run_time_key_are_followed(tmp_path) -> None:
    result = _scan(tmp_path, {"app.py": (
        "import ollama, sys\n" + _NESTED % "llama3.1:8b"
        + 'ollama.chat(model=CFG[sys.argv[1]]["model"], messages=[])\n'
    )})
    (entry,) = _choices(result)
    names = [c["name"] for c in json.loads((entry.properties or {})["model:candidates"])]
    assert names == ["phi3:mini", "llama3.1:8b"]  # never the sibling "fallback"


def test_the_same_model_in_every_branch_is_that_model(tmp_path) -> None:
    result = _scan(tmp_path, {"app.py": (
        "import ollama, sys\n" + _NESTED % "phi3:mini"
        + 'ollama.chat(model=CFG[sys.argv[1]]["model"], messages=[])\n'
    )})
    assert not _choices(result)
    assert _in_use(result) == {"phi3:mini"}


# --------------------------------------------------------------------------- R8-M1


def test_a_litellm_model_it_cannot_route_is_a_possible_external_processor(tmp_path) -> None:
    """R8-M1's unknown branch, read with R8-M2: the call still leaves through LiteLLM
    to an endpoint the scan cannot name. With no service at all the row was typed
    ``local_model_file`` and the vendor checks read "na"."""
    from aibom.compliance import run_all
    from aibom.integrations.devsecshield import scan_to_devsecshield

    for rel, body in {"app.py": (
        "import litellm\n"
        'litellm.completion(model="groq/llama3-8b-8192", messages=[])\n'
        'litellm.completion(model="Llama-3-70b-chat-hf", messages=[])\n'
    )}.items():
        (tmp_path / rel).write_text(body)
    result = scan_repo(pathlib.Path(tmp_path), level=4)
    assert _served(result, "Llama-3-70b-chat-hf") == ["AI endpoint (endpoint unknown)"]
    assert _served(result, "llama3-8b-8192") == ["Groq API"]
    rows = {r["component_name"]: r for r in scan_to_devsecshield(tmp_path, level=4)["results"]}
    assert rows["Llama-3-70b-chat-hf"]["component_type"] == "external_provider"
    fr = {r["id"]: r for r in run_all(result)["rbi_free_ai"]["requirements"]}
    assert fr["FREEAI-19-1"]["verdict"] != "na"
    assert "2 served model" in fr["FREEAI-19-1"]["evidence"]


@pytest.mark.parametrize(("model", "base", "service"), [
    ("Llama-3-70b-chat-hf", '"http://vllm.internal:8000/v1"', "AI gateway (vllm.internal:8000)"),
    ("gpt-4o", '"https://llm-proxy.corp.example/v1"', "AI gateway (llm-proxy.corp.example)"),
], ids=["unroutable", "routable"])
def test_an_unprefixed_litellm_model_with_its_own_api_base_runs_there(tmp_path, model, base, service) -> None:
    result = _scan(tmp_path, {"app.py": (
        "import litellm\n"
        'litellm.completion(model="groq/llama3-8b-8192", messages=[])\n'
        f'litellm.completion(model="{model}", api_base={base}, messages=[])\n'
    )})
    assert _served(result, model) == [service]
    assert _served(result, "llama3-8b-8192") == ["Groq API"]


@pytest.mark.parametrize("base", [
    'os.environ["VLLM_URL"]', "BASE", 'os.getenv("VLLM_URL", "http://localhost:8000/v1")',
], ids=["env", "variable", "env-with-default"])
def test_an_unroutable_litellm_model_with_an_unreadable_api_base_is_never_the_neighbours(tmp_path, base) -> None:
    result = _scan(tmp_path, {"app.py": (
        "import litellm, os\nBASE = pick()\n"
        'litellm.completion(model="groq/llama3-8b-8192", messages=[])\n'
        f'litellm.completion(model="Llama-3-70b-chat-hf", api_base={base}, messages=[])\n'
    )})
    assert _served(result, "Llama-3-70b-chat-hf") == ["AI endpoint (endpoint unknown)"]
