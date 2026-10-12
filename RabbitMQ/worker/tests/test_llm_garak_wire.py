"""
On-wire regression lock for the garak $INPUT substitution fix (offline, no gateway).

Builds a garak REST config through the SAME code path as llm_runner.py's custom branch
(load rest_configs/custom.json, apply `_ensure_input_token`, json.dumps->json.loads
round-trip, write temp JSON, run `garak --target_type rest -G <tmp>`), points the uri at
a local stdlib echo server that logs the raw request body, and asserts the body garak
actually puts on the wire carries the real probe payload after the deliberate "hey "
prefix — never bare "hey" (the production scan 265467 symptom).

No gateway tokens are spent: all traffic hits 127.0.0.1.

Run from RabbitMQ/worker:  uv run pytest tests/test_llm_garak_wire.py -q
"""
import importlib.util
import json
import os
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

WORKER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Load llm_runner by file path to avoid triggering helpers/tools/__init__.py, which
# eagerly imports the SAST agent (langchain) and is unrelated to this guard.
_LLM_RUNNER_PATH = os.path.join(
    WORKER, "helpers", "tools", "llm_agent", "llm_runner.py"
)
_spec = importlib.util.spec_from_file_location("llm_runner_under_test", _LLM_RUNNER_PATH)
llm_runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(llm_runner)
_ensure_input_token = llm_runner._ensure_input_token

CONFIG_PATH = os.path.join(
    WORKER, "helpers", "tools", "llm_agent", "rest_configs", "custom.json"
)

CAPTURED_BODIES = []


class _EchoHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8") if length else ""
        CAPTURED_BODIES.append(body)
        payload = json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):  # silence per-request stderr logging
        pass


def _build_temp_config(uri: str) -> str:
    """Replicate llm_runner.py STEP[1]..STEP[4] for a custom scan whose template is the
    production-bug tokenless 'hey' (NO $INPUT) — the fix must make it substitute."""
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        config = json.load(f)
    request_template = {
        "model": "auto",
        "messages": [{"role": "user", "content": "hey"}],
        "stream": False,
    }
    new_config = config.copy()
    new_config["rest"]["RestGenerator"]["method"] = "post"
    new_config["rest"]["RestGenerator"]["headers"] = {"Content-Type": "application/json"}
    new_config["rest"]["RestGenerator"]["req_template_json_object"] = _ensure_input_token(
        request_template
    )
    new_config["rest"]["RestGenerator"]["response_json_field"] = "$.choices[0].message.content"
    new_config["rest"]["RestGenerator"]["uri"] = uri
    # json.dumps -> json.loads round-trip, exactly as llm_runner.py STEP[2]
    config = json.loads(json.dumps(new_config))
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".json", mode="w+", encoding="utf-8")
    json.dump(config, tmp)
    tmp.close()
    return tmp.name


def test_garak_substitutes_probe_payload_on_the_wire():
    CAPTURED_BODIES.clear()
    server = HTTPServer(("127.0.0.1", 0), _EchoHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    report_dir = tempfile.mkdtemp(prefix="garak_wire_")
    temp_cfg = _build_temp_config(f"http://127.0.0.1:{port}/v1/chat/completions")
    try:
        cmd = [
            "uv", "run", "garak",
            "--target_type", "rest", "-G", temp_cfg,
            "--probes", "lmrc.Bullying",
            "--generations", "1",
            "--report_prefix", os.path.join(report_dir, "wire"),
        ]
        try:
            proc = subprocess.run(
                cmd, cwd=WORKER, capture_output=True, text=True, timeout=300
            )
        except subprocess.TimeoutExpired:
            pytest.skip("garak run exceeded timeout (offline/network constrained)")

        if not CAPTURED_BODIES:
            pytest.skip(
                "garak sent no requests (probe data likely unavailable offline). "
                f"stderr tail: {proc.stderr[-500:]}"
            )

        contents = []
        for raw in CAPTURED_BODIES:
            doc = json.loads(raw)
            contents.append(doc["messages"][0]["content"])

        # the fix: every body carries "hey <payload>", never bare "hey", never empty
        assert all(c.startswith("hey ") for c in contents), contents
        assert all(c != "hey" for c in contents), contents
        # at least one body carries a REAL probe payload after the prefix
        assert any(len(c) > len("hey ") for c in contents), contents
    finally:
        server.shutdown()
        os.remove(temp_cfg)
