"""Staging QA round 3, lane q3 minors in the engine.

Q3-08 a hardcoded key is typed "secret_credential", never an external provider.
Q3-09 a model is named by the API id the code passes, never a docstring's spelling.
Q3-10 one Bedrock service and one Ollama server where two scanners saw the same one;
      a self-hosted Ollama server names its provider.
Q3-13 SARIF results carry a physicalLocation (file, and line where known).
Q3-14 two scans of the same inventory carry distinct CycloneDX serialNumbers.
"""

from __future__ import annotations

import secrets
import string
from pathlib import Path

from aibom.emit.cyclonedx import emit_cyclonedx
from aibom.integrations.devsecshield import scan_to_devsecshield
from aibom.scan.pipeline import scan_repo


def _key() -> str:
    alphabet = string.ascii_letters + string.digits
    while True:
        body = "".join(secrets.choice(alphabet) for _ in range(48))
        if not any(w in body.lower() for w in ("abc", "123", "xxx", "your")):
            return "sk-" + body


def test_secret_row_is_a_credential(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(f'KEY = "{_key()}"\n')
    out = scan_to_devsecshield(str(tmp_path), level=4)
    (row,) = [r for r in out["results"] if r["component_kind"] == "secret"]
    assert row["component_type"] == "secret_credential"


def test_model_is_named_by_its_api_id(tmp_path: Path) -> None:
    (tmp_path / "ocr.py").write_text(
        "from openai import OpenAI\n\n\ndef ocr(img):\n"
        '    """OCR via OpenAI GPT-4o vision."""\n    c = OpenAI()\n'
        '    return c.chat.completions.create(**{"model": "gpt-4o", "messages": []})\n'
    )
    names = [
        c.name for c in scan_repo(tmp_path, level=4).components if c.kind == "model"
    ]
    assert names == ["gpt-4o"]


def test_bedrock_seen_twice_is_one_service(tmp_path: Path) -> None:
    (tmp_path / "bda.tf").write_text(
        'resource "aws_bedrockagent_agent" "a" {\n  agent_name = "x"\n'
        '  foundation_model = "amazon.titan-text-express-v1"\n}\n'
    )
    (tmp_path / "app.py").write_text(
        "import boto3\nc = boto3.client('bedrock-runtime')\n"
        "c.invoke_model(modelId='amazon.titan-text-express-v1', body='{}')\n"
    )
    result = scan_repo(tmp_path, level=4)
    bedrock = [
        c
        for c in result.components
        if c.kind in ("service", "cloud_service", "endpoint")
        and "bedrock" in c.name.lower()
    ]
    assert len(bedrock) == 1, [(c.bom_ref, c.name) for c in bedrock]
    refs = {c.bom_ref for c in result.components}
    assert all(e.src in refs and e.dst in refs for e in result.edges)


def test_ollama_seen_twice_is_one_server_with_a_provider(tmp_path: Path) -> None:
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  app:\n    build: .\n  ollama:\n    image: ollama/ollama:latest\n"
    )
    (tmp_path / "store.py").write_text(
        "import ollama\n\n\nclass Store:\n"
        "    def __init__(self, url):\n        self.url = url\n\n"
        "    def embed(self, text):\n"
        "        c = ollama.Client(host=self.url)\n"
        "        return c.embeddings(model='nomic-embed-text', prompt=text)\n"
    )
    result = scan_repo(tmp_path, level=4)
    servers = [
        c
        for c in result.components
        if c.kind in ("service", "cloud_service", "endpoint", "container")
        and c.name.lower().startswith("ollama")
    ]
    assert len(servers) == 1, [(c.bom_ref, c.name) for c in servers]
    assert servers[0].publisher == "Ollama (self-hosted)"
    assert "store.py" in (servers[0].properties or {}).get(
        "discovery:also_found_in", ""
    )


def test_servers_with_their_own_evidence_are_never_merged(tmp_path: Path) -> None:
    """An Ollama server an environment variable or a default names, or one whose
    configurations conflict, is a server of its own (no guess which it is)."""
    (tmp_path / "d.py").write_text(
        "import ollama, os\n"
        'c = ollama.Client(host=os.getenv("OLLAMA_URL", "http://10.0.0.9:11434"))\n'
        'c.chat(model="phi3:mini", messages=[])\n'
        'd = ollama.Client(host=os.environ["OLLAMA_HOST"])\n'
        'd.chat(model="phi3:mini", messages=[])\n'
    )
    (tmp_path / ".env").write_text("OLLAMA_HOST=http://10.0.0.5:11434\n")
    (tmp_path / ".env.prod").write_text("OLLAMA_HOST=https://ollama.example.com\n")
    result = scan_repo(tmp_path, level=4)
    servers = [c for c in result.components if c.kind == "endpoint"]
    assert len(servers) == 2, [(c.bom_ref, c.name) for c in servers]


def test_sarif_results_carry_file_and_line(tmp_path: Path) -> None:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "conf.py").write_text(f'import os\n\nKEY = "{_key()}"\n')
    out = scan_to_devsecshield(str(tmp_path), level=4)
    (res,) = [
        r
        for r in out["ai_bom_sarif"]["runs"][0]["results"]
        if r["ruleId"] == "HARDCODED_SECRET"
    ]
    physical = res["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"] == {
        "uri": "pkg/conf.py",
        "uriBaseId": "%SRCROOT%",
    }
    assert physical["region"] == {"startLine": 3}


def test_each_scan_has_its_own_serial_number(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text(
        "from openai import OpenAI\nc = OpenAI()\n"
        'c.chat.completions.create(model="gpt-4o", messages=[])\n'
    )
    result = scan_repo(tmp_path, level=1)
    pinned = emit_cyclonedx(result)["serialNumber"]
    assert emit_cyclonedx(result)["serialNumber"] == pinned  # goldens stay byte-stable
    result.generated_at = "2026-12-03T08:50:21Z"
    first = emit_cyclonedx(result)["serialNumber"]
    result.generated_at = "2026-12-03T09:10:02Z"
    second = emit_cyclonedx(result)["serialNumber"]
    assert len({pinned, first, second}) == 3
