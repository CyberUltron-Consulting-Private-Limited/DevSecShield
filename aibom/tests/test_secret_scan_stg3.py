"""Staging QA round 3, lane q3 (Q3-01 / Q3-07): no false-positive secrets, and the mask
keeps at most 4 characters of a value.

The false positives are the exact lines from pocketpaw (``planner.py:66``,
``chat.js:127``, ``redact.py:138``) and pcap-hunter (``config_ui.py:25``) that made
those repositories grade F on staging. Real-looking fake keys are built at test time
(never committed) and must still be found.
"""

from __future__ import annotations

import json
import secrets
import string
from pathlib import Path

from aibom.integrations.devsecshield import scan_to_devsecshield
from aibom.scan.pipeline import scan_repo
from aibom.scan.scanners.secret_scan import _detect, _mask

_EXAMPLE_WORDS = (
    "abc",
    "123",
    "xxx",
    "example",
    "your",
    "dummy",
    "placeholder",
    "redacted",
)

# pocketpaw src/pocketpaw/deep_work/planner.py:66
PLANNER = (
    '            specialties=["planning", "research", "architecture", '
    '"task-decomposition"],\n'
)
# pocketpaw src/pocketpaw/frontend/js/features/chat.js:127
CHAT_JS = (
    '                            return `<button class="ask-user-option" '
    "onclick=\"window._answerAskUser('${escaped.replace(/'/g, \"\\\\'\")}')\">"
    "${escaped}</button>`;\n"
)
# pocketpaw src/pocketpaw/security/redact.py:131-141 (the docstring example)
REDACT = '''def redact_output(text):
    """Redact secrets.

    Example:
        >>> redact_output("My API key is sk-abc123def456")
        'My API key is [REDACTED]'
    """
    return text
'''
# pcap-hunter app/ui/config_ui.py:25
CONFIG_UI = '_CONFIG_INITIALIZED_KEY = "_config_defaults_initialized"\n'


def _random_body(n: int) -> str:
    """A random key body with no example word in it (so the test never flakes)."""
    alphabet = string.ascii_letters + string.digits
    while True:
        body = "".join(secrets.choice(alphabet) for _ in range(n))
        if not any(w in body.lower() for w in _EXAMPLE_WORDS):
            return body


def _secrets(root: Path) -> list:
    return [c for c in scan_repo(root, level=1).components if c.kind == "secret"]


def test_qa_lines_are_not_secrets(tmp_path: Path) -> None:
    (tmp_path / "planner.py").write_text(PLANNER)
    (tmp_path / "chat.js").write_text(CHAT_JS)
    (tmp_path / "redact.py").write_text(REDACT)
    (tmp_path / "config_ui.py").write_text(CONFIG_UI)
    found = _secrets(tmp_path)
    assert found == [], [(c.name, c.properties) for c in found]


def test_each_qa_line_alone_has_no_hit() -> None:
    for text in (PLANNER, CHAT_JS, REDACT, CONFIG_UI):
        assert _detect(text) == [], text


def test_kebab_identifiers_and_html_classes_are_not_keys() -> None:
    assert _detect('cls = "risk-task-decomposition-planner-view"\n') == []
    assert _detect('<div class="btn mask-sk-long-class-name-for-layout">\n') == []
    assert _detect('<div className="desk-something-very-long-x1y2z3w4v5">\n') == []


def test_real_looking_keys_are_still_found(tmp_path: Path) -> None:
    legacy = "sk-" + _random_body(48)
    project = "sk-proj-" + _random_body(56)
    anthropic = "sk-ant-api03-" + _random_body(40)
    in_comment = "sk-proj-" + _random_body(56)
    (tmp_path / "app.py").write_text(
        f'OPENAI = "{legacy}"\nclient = OpenAI(api_key="{project}")\n'
        f'ANTHROPIC = "{anthropic}"\n# a real key pasted in a comment: {in_comment}\n'
    )
    found = _secrets(tmp_path)
    kinds = sorted((c.properties or {}).get("secret:kind") for c in found)
    assert kinds == [
        "anthropic_api_key",
        "openai_api_key",
        "openai_api_key",
        "openai_api_key",
    ]


def test_short_sk_tokens_are_not_keys() -> None:
    assert _detect('x = "sk-' + "a1B2c3D4e5F6g7H8" + '"\n') == []  # 16 chars after sk-


def test_mask_keeps_at_most_four_characters(tmp_path: Path) -> None:
    key = "sk-proj-" + _random_body(56)
    (tmp_path / "app.py").write_text(
        f'from openai import OpenAI\nc = OpenAI(api_key="{key}")\n'
        'c.chat.completions.create(model="gpt-4o", messages=[])\n'
    )
    blob = json.dumps(scan_to_devsecshield(str(tmp_path), level=4), default=str)
    assert key[:5] not in blob  # "sk-pr": no fifth character anywhere
    assert key[8:20] not in blob
    assert _mask(key) == key[:4] + f"…({len(key)} chars)"
    assert _mask("short-value-1234") == "***"


def test_secret_bom_ref_is_stable_across_processes(tmp_path: Path) -> None:
    import os
    import subprocess
    import sys

    (tmp_path / "app.py").write_text('KEY = "sk-' + _random_body(48) + '"\n')
    code = (
        "import sys;from aibom.scan.pipeline import scan_repo;"
        "print([c.bom_ref for c in scan_repo(sys.argv[1], level=1).components"
        " if c.kind == 'secret'])"
    )
    outs = set()
    for seed in ("1", "2"):
        env = {**os.environ, "PYTHONHASHSEED": seed}
        out = subprocess.run(
            [sys.executable, "-c", code, str(tmp_path)],
            capture_output=True,
            text=True,
            env=env,
            check=True,
        )
        outs.add(out.stdout)
    assert len(outs) == 1, outs
