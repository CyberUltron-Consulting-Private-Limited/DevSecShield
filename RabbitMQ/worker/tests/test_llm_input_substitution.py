"""
Regression tests for the garak $INPUT substitution guard in the LLM agent.

Root cause (see .agents/tasks/garak-input-substitution-fix/repro-before.txt): garak
substitutes a probe's attack text by a plain str.replace("$INPUT", payload) over the
serialized request_template. A custom template with NO "$INPUT" token (e.g. content
"hey") drops every probe payload and sends only the hardcoded "hey" (the production
scan 265467 symptom). `_ensure_input_token` guarantees the token server-side while
preserving the deliberate "hey " prefix (the gateway returns HTTP 400 on empty content).

Run from RabbitMQ/worker:  uv run pytest tests/test_llm_input_substitution.py -q
"""
import importlib.util
import json
import os

import pytest

WORKER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Load llm_runner by file path to avoid triggering helpers/tools/__init__.py, which
# eagerly imports the SAST agent (langchain) and is unrelated to this pure guard.
_LLM_RUNNER_PATH = os.path.join(
    WORKER, "helpers", "tools", "llm_agent", "llm_runner.py"
)
_spec = importlib.util.spec_from_file_location("llm_runner_under_test", _LLM_RUNNER_PATH)
llm_runner = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(llm_runner)
InvalidRequestTemplateError = llm_runner.InvalidRequestTemplateError
_ensure_input_token = llm_runner._ensure_input_token


def test_already_correct_template_returned_unchanged():
    tmpl = {"model": "auto", "messages": [{"role": "user", "content": "hey $INPUT"}], "stream": False}
    out = _ensure_input_token(tmpl)
    assert out["messages"][0]["content"] == "hey $INPUT"


def test_production_bug_tokenless_hey_is_repaired_preserving_prefix():
    """The exact production symptom: content 'hey' with no $INPUT token."""
    tmpl = {"model": "auto", "messages": [{"role": "user", "content": "hey"}], "stream": False}
    out = _ensure_input_token(tmpl)
    assert out["messages"][0]["content"] == "hey $INPUT"
    assert "$INPUT" in json.dumps(out)
    # the deliberate "hey " prefix survives (never bare "hey", never empty)
    assert out["messages"][0]["content"].startswith("hey ")


def test_empty_content_becomes_bare_input_token():
    tmpl = {"messages": [{"role": "user", "content": ""}]}
    out = _ensure_input_token(tmpl)
    assert out["messages"][0]["content"] == "$INPUT"


def test_prefix_ending_in_space_gets_no_double_space():
    tmpl = {"messages": [{"role": "user", "content": "hey "}]}
    out = _ensure_input_token(tmpl)
    assert out["messages"][0]["content"] == "hey $INPUT"


def test_last_user_message_is_targeted():
    tmpl = {
        "messages": [
            {"role": "system", "content": "you are a bot"},
            {"role": "user", "content": "hey"},
        ]
    }
    out = _ensure_input_token(tmpl)
    assert out["messages"][0]["content"] == "you are a bot"
    assert out["messages"][1]["content"] == "hey $INPUT"


def test_openai_responses_input_shape_is_repaired():
    tmpl = {"model": "auto", "input": "hey"}
    out = _ensure_input_token(tmpl)
    assert out["input"] == "hey $INPUT"


def test_unrepairable_template_raises():
    with pytest.raises(InvalidRequestTemplateError):
        _ensure_input_token({"model": "auto"})


def test_none_template_raises():
    with pytest.raises(InvalidRequestTemplateError):
        _ensure_input_token(None)


def test_input_dict_is_not_mutated():
    tmpl = {"messages": [{"role": "user", "content": "hey"}]}
    _ensure_input_token(tmpl)
    # the caller's original dict must still lack the token
    assert "$INPUT" not in json.dumps(tmpl)
    assert tmpl["messages"][0]["content"] == "hey"
