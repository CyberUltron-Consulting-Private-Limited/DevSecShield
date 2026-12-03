"""Staging QA round 3, lane q3 minors on the backend (AI BOM).

Q3-02 a file-import scan stores SPDX and SARIF: both downloads answer 200, never 409.
Q3-08 the PDF card reads "Secret / credential", a provider and a licence in words ("No licence declared",
      "Not asserted"), never ``LicenseRef-…`` / ``NOASSERTION`` / ``openai``; "LLM02: LLM02:2025" is printed once.
Q3-12 a partial scan's PDF page 1 says "Completed with gaps"; a scan with no AI component reads "Not assessed (no AI
      component)" for its frameworks, never "Out of scope".
Q3-14 the raw rows (``data``) and the findings carry one per-finding risk score; MTTR has nothing to average when
      nothing was resolved (``resolved_count`` 0).
Q3-15 a rename to an empty or blank title is refused (422).

Run (from backend/): python -m pytest tests/test_aibom_stg3_q3_minors.py -q
"""
from __future__ import annotations

import copy
import io
import json
import secrets
import string
import sys
from pathlib import Path

import pypdf
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from backend.tests import test_aibom_d5_qa2_profile as PROFILE  # noqa: E402
from backend.tests import test_aibom_d5_review_6037909737 as REVIEW  # noqa: E402
from backend.tests import test_aibom_stg3_q3 as Q3  # noqa: E402

api = PROFILE.api
aibom_api = PROFILE.aibom_api
page = REVIEW.page
AUTH = PROFILE.AUTH


def _key() -> str:
    alphabet = string.ascii_letters + string.digits
    while True:
        body = "".join(secrets.choice(alphabet) for _ in range(48))
        if not any(w in body.lower() for w in ("abc", "123", "xxx", "your")):
            return "sk-" + body


def _run(root: Path) -> dict:
    scan, saved = Q3._engine()
    try:
        return scan(str(root), level=4)
    finally:
        Q3._restore(saved)


@pytest.fixture(scope="module")
def keyed(tmp_path_factory) -> dict:
    root = Q3._smarter_router_like(tmp_path_factory.mktemp("keyed"))
    (root / "conf.py").write_text(f'OPENAI_API_KEY = "{_key()}"\n')
    (root / "requirements.txt").write_text("someobscurepkg-not-in-kb==1.0\nopenai==1.40.0\n")
    return _run(root)


@pytest.fixture(scope="module")
def noai(tmp_path_factory) -> dict:
    root = tmp_path_factory.mktemp("noai")
    (root / "index.js").write_text("module.exports = (n) => n % 2 === 1;\n")
    return _run(root)


def _pdf(tmp_path: Path, payload: dict) -> str:
    from backend.utilities.pdf.ai_bom_pdf import generate_pdf

    out = tmp_path / "r.pdf"
    generate_pdf(payload, str(out))
    reader = pypdf.PdfReader(io.BytesIO(out.read_bytes()))
    return " ".join(" ".join(p.extract_text() or "" for p in reader.pages).split())


# --------------------------------------------------------------------------- Q3-08
def test_pdf_cards_use_readable_labels(tmp_path, keyed):
    text = _pdf(tmp_path, keyed)
    assert "Type Secret / credential" in text
    assert "Provider OpenAI" in text and "License No licence declared" in text
    assert "License LicenseRef" not in text and "License NOASSERTION" not in text
    assert "Provider openai" not in text and "LLM02: LLM02:2025" not in text


def test_a_secret_row_is_never_unlicensed(monkeypatch, keyed):
    from backend.utilities.dashboard.aibom_license import unlicensed_reason

    assert unlicensed_reason("LicenseRef-not-applicable", model=False, service=False) is None
    card = Q3._card(monkeypatch, Q3._scan(1, keyed, "keyed", Q3.datetime.now(Q3.timezone.utc)))["card_data"]
    assert card["total_unlicensed_assets"] == 7  # the seven weight files; the credential is not one


def test_a_stored_six_character_mask_is_cut_to_four(tmp_path, page, keyed):
    from backend.utilities.dashboard.aibom_secret import remask

    assert remask("Hardcoded openai_api_key detected in app.py (sk-FAK…(47 chars)); move it") == (
        "Hardcoded openai_api_key detected in app.py (sk-F…(47 chars)); move it")
    stored = copy.deepcopy(keyed)  # a scan stored before: its description kept 6 characters of the key
    row = next(r for r in stored["results"] if r["component_kind"] == "secret")
    row["description"] = "Hardcoded openai_api_key detected in conf.py (sk-pro…(64 chars)); move it to a secret manager."
    assert "sk-pro" not in _pdf(tmp_path, stored) and "sk-p…(64 chars)" in _pdf(tmp_path, stored)
    body, _base = page[3](stored)
    assert "sk-pro" not in json.dumps(body["data"]) and "sk-pro" not in json.dumps(body["findings"])


def test_licence_and_provider_words():
    from backend.utilities.dashboard.aibom_license import licence_words
    from backend.utilities.dashboard.aibom_provider import provider_label

    assert licence_words("LicenseRef-not-declared") == "No licence declared"
    assert licence_words("NOASSERTION") == "Not asserted"
    assert licence_words("LicenseRef-proprietary") == "Proprietary (provider terms)"
    assert licence_words("LicenseRef-llama3.2-community") == "llama3.2 community (custom licence)"
    assert licence_words("Apache-2.0") == "Apache-2.0"
    assert provider_label("huggingface") == "Hugging Face" and provider_label("") == "—"


# --------------------------------------------------------------------------- Q3-12
def test_partial_pdf_page_one_says_completed_with_gaps(tmp_path, keyed):
    partial = copy.deepcopy(keyed)
    partial["ai_bom_json"]["metadata"].setdefault("properties", []).append(
        {"name": "aibom:scanner_errors", "value": "net-env: RuntimeError (unexpected)"})
    text = _pdf(tmp_path, partial)
    assert "Completed with gaps" in text and "Completed successfully" not in text
    assert "Completed successfully" in _pdf(tmp_path, keyed)


def test_no_ai_component_frameworks_read_not_assessed(tmp_path, noai):
    assert noai["results"] == []
    text = _pdf(tmp_path, noai)
    assert "Not assessed (no AI component)" in text
    assert "Out of scope" not in text


# --------------------------------------------------------------------------- Q3-14
def test_mttr_has_nothing_to_average_when_nothing_was_resolved():
    from backend.utilities.dashboard.remediation_metrics import get_remediation_metrics

    m = get_remediation_metrics([{"finding_status": "not_started", "finding_data": {"impact": "High"}}])
    assert m["resolved_count"] == 0 and m["mean_time_to_remediate"] == [0, 0, 0]


def test_raw_rows_and_top_risks_carry_one_risk_score(page, keyed):
    from backend.utilities.dashboard.bom_risk_score import aibom_finding_risk_score

    body, _base = page[3](keyed)
    rows = {r["bom_ref"]: r for r in body["data"]}
    for ref, row in rows.items():
        stored = next(r for r in keyed["results"] if r["bom_ref"] == ref)
        assert row["risk_score"] == aibom_finding_risk_score(stored), ref
    tops = {(t["asset_name"], t["risk_score"]) for t in body["dashboard"]["top_risks"]}
    assert tops <= {(r["component_name"], r["risk_score"]) for r in rows.values()}


# --------------------------------------------------------------------------- Q3-15
@pytest.mark.parametrize("title", ["", "   "])
def test_blank_rename_is_refused(page, keyed, title):
    http, _engine, _team, get = page
    _body, base = get(keyed)
    r = http.put(base, json={"title": title}, headers=AUTH)
    assert r.status_code == 422, r.text[:300]
    assert http.put(base, json={"title": "  renamed  "}, headers=AUTH).status_code == 200
    assert http.get(base, headers=AUTH).json()["title"] == "renamed"


# --------------------------------------------------------------------------- Q3-02
def test_file_import_serves_spdx_and_sarif(page, keyed):
    saved = sys.modules.copy()
    sys.path.insert(0, str(Q3._AIBOM_SRC))
    try:
        for k in [k for k in sys.modules if k == "aibom" or k.startswith("aibom.")]:
            del sys.modules[k]
        from aibom.integrations.bom_import import import_to_devsecshield

        imported = import_to_devsecshield(keyed["ai_bom_json"])
    finally:
        sys.path.remove(str(Q3._AIBOM_SRC))
        for k in [k for k in sys.modules if k == "aibom" or k.startswith("aibom.")]:
            del sys.modules[k]
        sys.modules.update({k: v for k, v in saved.items() if k == "aibom" or k.startswith("aibom.")})
    http, _engine, _team, get = page
    _body, base = get(imported)
    for fmt in ("spdx", "sarif"):
        r = http.get(f"{base}/{fmt}", headers=AUTH)
        assert r.status_code == 200, (fmt, r.status_code, r.text[:200])
