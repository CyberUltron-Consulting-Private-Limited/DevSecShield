"""Review 6108008689 of #498 (D5 AI BOM), B1: a string value the scanned repository
holds (a key beside the model argument, a password in an Ollama URL) reaches none of
what the platform serves from a scan: the stored page data, the exported PDF, the
evidence pack (report, CycloneDX, SPDX, SARIF, compliance).

Every value is generated when the test runs; none is a real credential.
"""

from __future__ import annotations

import json
import pathlib
import secrets
import string
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from backend.tests import test_aibom_d5_qa2_profile as PROFILE  # noqa: E402

api = PROFILE.api
aibom_api = PROFILE.aibom_api
AUTH = PROFILE.AUTH
_ALNUM = string.ascii_letters + string.digits


def _fake(n: int = 24) -> str:
    return "Zq" + "".join(secrets.choice(_ALNUM) for _ in range(n - 2))


def _leaks(value: str, text: str) -> bool:
    """Whether any 8-character fragment of ``value`` is in ``text`` (line breaks of
    the PDF text ignored)."""
    flat = "".join(text.split())
    return any(value[i : i + 8] in flat for i in range(len(value) - 7))


@pytest.fixture()
def leaky_repo(tmp_path):
    values = {name: _fake() for name in ("pick", "default", "cond", "js", "next", "pw", "tok", "code")}
    key = "sk" + "-" + values["next"]
    files = {
        "a.py": (
            "from langchain_openai import ChatOpenAI\nimport os\n"
            f'one = ChatOpenAI(model=pick(key="sk-{values["pick"]}"))\n'
            f'two = ChatOpenAI(model=os.getenv("MODEL", "{values["default"]}"))\n'
            f'three = ChatOpenAI(model=NAMES["tier (a"], api_key="{key}")\n'
        ),
        "b.py": (
            "import litellm\nM = {\"a\": \"gpt-4o\", \"b\": \"gpt-4o-mini\"}\n"
            f'def f(k):\n    return litellm.completion(model=M[k if k != "{values["cond"]}" else "b"], messages=[])\n'
        ),
        "c.ts": (
            'import { ChatOpenAI } from "@langchain/openai";\n'
            f'const llm = new ChatOpenAI({{ model: process.env.MODEL ?? "{values["js"]}" }});\n'
        ),
        "d.py": (
            "import ollama, os\n"
            f'c = ollama.Client(host=os.getenv("OLLAMA_URL", "http://root:{values["code"]}@10.0.0.9:11434"))\n'
            'c.chat(model="phi3:mini", messages=[])\n'
            'd = ollama.Client(host=os.environ["OLLAMA_HOST"])\nd.chat(model="phi3:mini", messages=[])\n'
        ),
        ".env": f"OLLAMA_HOST=http://root:{values['pw']}@10.0.0.5:11434\n",
        ".env.prod": f"OLLAMA_HOST=https://ollama.example.com/?token={values['tok']}\n",
    }
    for rel, body in files.items():
        (tmp_path / rel).write_text(body)
    return tmp_path, values


def test_no_value_of_the_scanned_code_reaches_the_page_the_pdf_or_the_pack(aibom_api, leaky_repo):
    root, values = leaky_repo
    payload = PROFILE._engine(root)
    snippets = [r.get("snippet") for r in payload["results"] if r.get("snippet")]
    assert snippets, "the fixture must produce call-site evidence"
    stored = json.dumps(payload, default=str)

    http, _engine, _team_id, store = aibom_api
    base = store(payload)
    export = http.get(f"{base}/export", headers=AUTH)
    assert export.status_code == 200, export.text[:300]
    pdf_text = PROFILE._pdf_text(export.content)
    assert "ChatOpenAI" in pdf_text  # the call-site evidence is printed
    pack = PROFILE._pack(http, base)
    assert any(n.endswith(".pdf") for n in pack)

    surfaces = {"stored scan data": stored, "export PDF": pdf_text}
    for name, body in pack.items():
        surfaces[f"pack:{name}"] = (
            PROFILE._pdf_text(body) if name.endswith(".pdf") else body.decode("utf-8", "replace")
        )
    leaked = sorted(
        f"{label} in {where}" for where, text in surfaces.items()
        for label, value in values.items() if _leaks(value, text)
    )
    assert leaked == []
    # the evidence itself is still there, with names readable and values masked
    assert any("os.getenv(\"MODEL\", \"…\")" in s for s in snippets), snippets
    assert "http://10.0.0.9:11434" in stored and "https://ollama.example.com" in stored
