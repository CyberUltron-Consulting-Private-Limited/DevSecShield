"""Model replies for the IaC map-reduce must yield one JSON object, including gpt-oss reasoning."""
from __future__ import annotations

import os
import sys

WORKER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if WORKER not in sys.path:
    sys.path.insert(0, WORKER)

from helpers.context.base_context import _json_output_error, _json_retry_payload  # noqa: E402
from helpers.context.base_utilities import _load_model_json  # noqa: E402


def test_reasoning_before_the_object_is_ignored():
    reply = '<reasoning>combine the findings</reasoning>\n{"vulnerabilities": []}'
    assert _load_model_json(reply) == {"vulnerabilities": []}


def test_unclosed_reasoning_still_finds_the_object():
    reply = '<reasoning>still thinking\n{"vulnerabilities": [{"title": "open"}]}\n'
    assert _load_model_json(reply)["vulnerabilities"][0]["title"] == "open"


def test_a_missing_comma_and_a_raw_newline_are_repaired():
    reply = """{
      "vulnerabilities": [
        {"title": "group", "description": "line1
line2"}
        {"title": "bucket"}
      ]
    }"""
    parsed = _load_model_json(reply)
    assert [item["title"] for item in parsed["vulnerabilities"]] == ["group", "bucket"]
    assert parsed["vulnerabilities"][0]["description"] == "line1\nline2"


def test_a_markdown_fence_inside_a_snippet_is_kept():
    reply = """</reasoning>{
      "vulnerabilities": [{
        "title": "public bucket",
        "suggested_fix": "block public access\\n```\\nrestrict_public_buckets = true\\n```"
      }]
    }"""
    parsed = _load_model_json("<reasoning>craft JSON\n" + reply)
    assert parsed["vulnerabilities"][0]["title"] == "public bucket"
    assert "restrict_public_buckets" in parsed["vulnerabilities"][0]["suggested_fix"]


def test_a_reply_with_no_object_raises():
    try:
        _load_model_json("<reasoning>no findings yet</reasoning>")
    except ValueError as exc:
        assert "JSON object not found" in str(exc)
    else:
        raise AssertionError("expected a missing JSON object to fail")


def test_a_bad_json_reply_is_retried_once_with_a_different_prompt():
    assert _json_output_error(ValueError("JSON object not found in model response"))
    assert _json_output_error(ValueError("Expecting ',' delimiter: line 110 column 6"))
    assert not _json_output_error(ValueError("Documents are not set"))
    retried = _json_retry_payload({"text": "snippets", "summary": "so far"})
    assert retried["text"] != "snippets"
    assert "only one JSON object" in retried["text"]
    assert "only one JSON object" in retried["summary"]
