"""Review 6235087631 of #556 (stg4 q3), backend side.

m1  an AI BOM zip upload passes its file name to the worker (``zip_dict_context.upload_name``): a flat upload's
    repository is named after it, never after the worker's random extraction directory.
m2  a scan stored before this build shows its leaked key's readable name and the rotate / revoke fix on the findings
    API, the raw rows, the results card's top risks and the PDF (it kept ``aws_access_key_id`` and the AI-governance
    fix). The backend's labels and fix are the engine's.

Run (from backend/): python -m pytest tests/test_aibom_stg4_q3_review.py -q
"""
from __future__ import annotations

import asyncio
import copy
import io
import sys
import types
from datetime import datetime, timezone
from pathlib import Path

import pypdf
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from backend.tests import test_aibom_d5_qa2_profile as PROFILE  # noqa: E402
from backend.tests import test_aibom_d5_review_6037909737 as REVIEW  # noqa: E402
from backend.tests import test_aibom_stg3_q3 as Q3  # noqa: E402
from backend.tests import test_aibom_stg4_q3 as STG4  # noqa: E402

api = PROFILE.api
aibom_api = PROFILE.aibom_api
page = REVIEW.page
AUTH = PROFILE.AUTH
carded = STG4.carded

_OLD_FIX = "Review this AI/ML component and bring it under AI governance."


def _stored_before(run: dict) -> dict:
    """The run as a scan stored before readable secret names: raw kind, provider "credential", the governance fix."""
    payload = copy.deepcopy(run)
    for row in payload["results"]:
        if row.get("component_kind") == "secret":
            row.update(title="aws_access_key_id", component_name="aws_access_key_id", source="credential",
                       suggested_fix=_OLD_FIX,
                       description=row["description"].replace("AWS access key ID", "aws_access_key_id"))
    return payload


def test_backend_labels_and_fix_are_the_engines():
    from backend.utilities.dashboard.aibom_secret import SECRET_FIX, SECRET_LABELS

    scan, saved = Q3._engine()
    try:
        from aibom.scan.scanners import secret_scan
    finally:
        Q3._restore(saved)
    assert SECRET_FIX == secret_scan.SECRET_FIX
    assert SECRET_LABELS == {k: v[0] for k, v in secret_scan.SECRET_KINDS.items()}


def test_a_stored_key_reads_with_its_label_and_fix(page, monkeypatch, carded, tmp_path):
    from backend.utilities.db import findings as findings_mod
    from backend.utilities.pdf.ai_bom_pdf import generate_pdf

    old = _stored_before(carded)
    # raw rows of GET /scan
    http, _engine, _team, get = page
    body, _base = get(old)
    rows = body["data"] if isinstance(body["data"], list) else body["data"]["results"]
    secret = next(r for r in rows if r.get("component_kind") == "secret")
    assert (secret["component_name"], secret["source"]) == ("AWS access key ID", "aws")
    assert secret["suggested_fix"].startswith("Rotate or revoke this credential")
    assert "Hardcoded AWS access key ID detected" in secret["description"]
    # the findings API (what the page's table and dialog show)
    stored = [{"_id": f"f{i}", "finding_data": r, "finding_status": "not_started"} for i, r in enumerate(old["results"])]
    monkeypatch.setattr(findings_mod, "get_findings_for_scan_id", lambda **_k: stored)
    found = next(f for f in findings_mod.get_findings_for_scan_type("ai_bom", 1) if f["asset_kind"] == "secret")
    assert (found["title"], found["asset_name"], found["provider"]) == ("AWS access key ID", "AWS access key ID", "aws")
    assert found["suggested_fix"].startswith("Rotate or revoke this credential")
    # the results card's top risks
    card = Q3._card(monkeypatch, Q3._scan(1, old, "old", datetime.now(timezone.utc)))
    tops = [t for t in card["top_risks"] if "credential" in str(t).lower() or "aws" in str(t).lower()]
    assert tops and all("aws_access_key_id" not in str(t) for t in tops)
    # the PDF
    out = tmp_path / "r.pdf"
    generate_pdf(old, str(out))
    text = " ".join(" ".join(p.extract_text() or "" for p in pypdf.PdfReader(io.BytesIO(out.read_bytes())).pages).split())
    assert "AWS access key ID" in text and "aws_access_key_id" not in text
    card_text = text.split("Asset AWS access key ID", 1)[1][:1500]  # the secret's detail card
    assert "Rotate or revoke this credential" in card_text and _OLD_FIX not in card_text


def test_another_stored_row_is_unchanged():
    from backend.utilities.dashboard.aibom_secret import restore_secret_row

    row = {"component_type": "local_model_file", "component_name": "aws_access_key_id", "suggested_fix": _OLD_FIX}
    assert restore_secret_row(row) == row


def test_a_zip_upload_passes_its_file_name(monkeypatch):
    from backend.utilities.scan import format_input

    monkeypatch.setattr(format_input, "upload_file", lambda *_a, **_k: {"bucket": "b", "object_name": "o"})
    monkeypatch.setattr(format_input, "_require_zip", lambda _b: None)

    class Upload:
        filename = "qa4-q3-repo-flat.zip"

        async def read(self):
            return b"PK\x03\x04 zip bytes"

    payload = types.SimpleNamespace(ai_bom=types.SimpleNamespace(zip_file_used=True, repo_context=None,
                                                                 ai_bom_file_used=False, scan_binaries=False))
    kwargs = asyncio.run(format_input.format_input_for_scan("ai_bom", payload, Upload()))
    assert kwargs["zip_dict_context"] == {"bucket_name": "b", "object_name": "o",
                                          "upload_name": "qa4-q3-repo-flat.zip"}
