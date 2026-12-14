"""Review 6184914027 of #549, M1: the "example key in docs" skip must never drop a real
key. 2,000 seeded random keys per provider shape, each in a comment and in a
docstring, are all found (on the reviewer's run the earlier rule skipped 6% of AWS ids
and 0.25-0.7% of the other shapes). Documentation examples stay skipped, and the four
staging false positives stay gone."""

from __future__ import annotations

import random
import string

import pytest

from aibom.scan.scanners.secret_scan import _detect

ALNUM = string.ascii_letters + string.digits
UPNUM = string.ascii_uppercase + string.digits
URLSAFE = ALNUM + "_-"


def _shapes(rng: random.Random) -> dict[str, str]:
    def r(alpha: str, n: int) -> str:
        return "".join(rng.choice(alpha) for _ in range(n))

    return {
        "aws_access_key_id": "AKIA" + r(UPNUM, 16),
        "openai_api_key": "sk-" + r(ALNUM, 48),
        "openai_project_key": "sk-proj-" + r(URLSAFE, 56),
        "anthropic_api_key": "sk-ant-api03-" + r(URLSAFE, 40),
        "huggingface_token": "hf_" + r(ALNUM, 34),
    }


CONTEXTS = {
    "comment": "import os\n# the key we use: {k}\nx = 1\n",
    "js_comment": "const a = 1; // key {k}\n",
    "docstring": (
        'def f():\n    """Calls the API.\n\n    Key: {k}\n    """\n    return 1\n'
    ),
}


@pytest.mark.parametrize("context", sorted(CONTEXTS))
def test_no_random_key_in_docs_is_skipped(context):
    rng = random.Random(f"6184914027-{context}")
    missed: dict[str, int] = {}
    for _ in range(2000):
        for shape, key in _shapes(rng).items():
            found = {v for _k, v in _detect(CONTEXTS[context].format(k=key))}
            if key not in found:
                missed[shape] = missed.get(shape, 0) + 1
    assert missed == {}, missed


@pytest.mark.parametrize(
    "example",
    [
        "AKIAIOSFODNN7EXAMPLE",  # AWS's documentation id
        "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "sk-your_api_key_here_0000000000000",
        "sk-abc123def456ghi789jkl012mno345",
        "sk-proj-REDACTED-REDACTED-REDACTED-1",
        "hf_" + "aaaaaaaaaaaaaaaaaaaaaaaaaa",
    ],
)
def test_documentation_examples_stay_skipped(example):
    assert _detect(f"# e.g. {example}\n") == []
    assert _detect(f'"""Example:\n    {example}\n"""\n') == []


def test_a_real_key_in_code_is_found_whatever_it_holds():
    # an "abc" / "123" / "your" inside a key in code never matters
    key = "sk-" + "Zq9" + "abc" + "123" + "your" + "Lk2Mn8Pq4Rs6Tv1Wx3Yz5Ab7"
    assert ("openai_api_key", key) in _detect(f'K = "{key}"\n')
