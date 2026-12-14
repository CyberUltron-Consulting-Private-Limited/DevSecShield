"""Staging QA round 4, lane q3 on the backend (AI BOM).

N4  a carded model (engine ``local_model``) is a model on the card and in the PDF.
N5  a leaked AWS key reads "AWS access key ID", provider AWS, remediation rotate / revoke, on the page's API and in
    the PDF; a key stored before (provider "credential", name ``aws_access_key_id``) is AWS's too; no ``LicenseRef-``.
N6  an uploaded AI BOM the import refuses is refused at the estimate (400 with the reason), before any charge.
N7  a rename to ``{"title": null}`` or a body with nothing to update (``{}``) is refused (422).
N8  the team tile's ``risk_posture_scope`` lists one name per scan id, and its needs-evidence count is the sum of the
    results cards of those scans (a scan with no AI component included).
Q3-14 the PDF findings catalog wraps a location at "/" only, never inside a file name.

Run (from backend/): python -m pytest tests/test_aibom_stg4_q3.py -q
"""
from __future__ import annotations

import copy
import io
import random
import string
import sys
import types
from datetime import datetime, timedelta, timezone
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


def _fake_aws_key() -> str:
    rnd = random.SystemRandom()
    while True:
        body = "".join(rnd.choice(string.ascii_uppercase + string.digits) for _ in range(16))
        if "EXAMPLE" not in body:
            return "AKIA" + body


def _run(root: Path, **kw) -> dict:
    scan, saved = Q3._engine()
    try:
        return scan(str(root), level=4, **kw)
    finally:
        Q3._restore(saved)


@pytest.fixture(scope="module")
def carded(tmp_path_factory) -> dict:
    root = tmp_path_factory.mktemp("carded")
    (root / "MODEL_CARD.md").write_text("---\nname: tiny-model\nlicense: apache-2.0\n---\n# tiny-model\n")
    (root / "model.safetensors").write_bytes(b"\1" * 256)
    vendor = root / "third_party" / "other-vendor-model"
    vendor.mkdir(parents=True)
    (vendor / "pytorch_model.bin").write_bytes(b"\2" * 256)
    (root / "aws_job.py").write_text(f'AWS_ACCESS_KEY_ID = "{_fake_aws_key()}"\n')
    return _run(root)


@pytest.fixture(scope="module")
def empty(tmp_path_factory) -> dict:
    root = tmp_path_factory.mktemp("noai")
    (root / "main.py").write_text("print('hello')\n")
    return _run(root)


def _pdf_text(run: dict, tmp_path: Path) -> str:
    from backend.utilities.pdf.ai_bom_pdf import generate_pdf

    out = tmp_path / "r.pdf"
    generate_pdf(run, str(out))
    pages = pypdf.PdfReader(io.BytesIO(out.read_bytes())).pages
    return " ".join(" ".join(p.extract_text() or "" for p in pages).split())


# --------------------------------------------------------------------------- N4 / N5
def test_a_carded_model_is_counted_as_a_model(monkeypatch, carded):
    from backend.utilities.dashboard.aibom_provider import is_model_asset

    row = next(r for r in carded["results"] if r["component_name"] == "tiny-model")
    assert row["component_type"] == "local_model" and is_model_asset(row)
    card = Q3._card(monkeypatch, Q3._scan(1, carded, "carded", datetime.now(timezone.utc)))["card_data"]
    models = [c for c in carded["ai_bom_json"]["components"] if c["type"] == "machine-learning-model"]
    assert card["total_models"] == len(models) == 3


def test_a_leaked_aws_key_reads_as_aws_in_the_api_and_the_pdf(page, carded, tmp_path):
    http, _engine, _team, get = page
    body, _base = get(carded)
    rows = body["data"] if isinstance(body["data"], list) else body["data"]["results"]
    secret = next(r for r in rows if r.get("component_kind") == "secret")
    assert (secret["component_name"], secret["source"]) == ("AWS access key ID", "aws")
    assert secret["suggested_fix"].startswith("Rotate or revoke this credential")
    assert body["dashboard"]["provider_distribution"].get("aws") == 1
    text = _pdf_text(carded, tmp_path)
    assert "#1 AWS access key ID" in text or "AWS access key ID" in text
    assert "Provider AWS" in text
    assert "Rotate or revoke this credential" in text
    assert "bring it under AI governance" not in text.split("AWS access key ID", 1)[1][:1500]
    assert "LicenseRef-" not in text and "Not applicable (credential)" not in text


def test_a_key_stored_before_is_aws_too():
    from backend.utilities.dashboard.aibom_provider import provider_label, resolve_aibom_provider

    row = {"component_name": "aws_access_key_id", "component_type": "secret_credential", "source": "credential"}
    assert resolve_aibom_provider(row) == "aws" and provider_label("aws") == "AWS"
    generic = {"component_name": "generic_credential", "component_type": "secret_credential", "source": "credential"}
    assert resolve_aibom_provider(generic) == "credential"


# --------------------------------------------------------------------------- N6
def test_an_oversized_upload_is_refused_at_the_estimate():
    from backend.utilities.scan.estimate_scan import _estimation_failure

    reason = ("Error in initializing AIBOMAgent: The uploaded AI BOM is too large to import: 10,008 components and "
              "services (0 models and weight files), 0 dependency references. The limits are 10,000 components.")
    exc = _estimation_failure(types.SimpleNamespace(result=ValueError(reason)), "ai_bom")
    assert exc.status_code == 400
    assert exc.detail.startswith("The uploaded AI BOM is too large to import")
    for text in ("The uploaded file is not valid JSON. Upload the CycloneDX (JSON) AI BOM.",
                 "The uploaded file is not a CycloneDX JSON AI BOM. Upload the CycloneDX (JSON) AI BOM."):
        assert _estimation_failure(types.SimpleNamespace(result=ValueError(text)), "ai_bom").status_code == 400
    # another scan type's unknown failure is still a 500
    assert _estimation_failure(types.SimpleNamespace(result=ValueError(reason)), "sast").status_code == 500


# --------------------------------------------------------------------------- N7
@pytest.mark.parametrize("body", [{"title": None}, {}])
def test_a_rename_with_nothing_to_set_is_refused(page, carded, body):
    http, _engine, _team, get = page
    _body, base = get(carded)
    before = http.get(base, headers=AUTH).json()["title"]
    r = http.put(base, json=body, headers=AUTH)
    assert r.status_code == 422, r.text[:300]
    assert http.get(base, headers=AUTH).json()["title"] == before
    assert http.put(base, json={"title": "renamed"}, headers=AUTH).status_code == 200


# --------------------------------------------------------------------------- N8
def test_tile_scope_names_one_per_scan_and_needs_evidence_sums_the_cards(monkeypatch, carded, empty):
    from backend.utilities.dashboard import scan_list

    now = datetime.now(timezone.utc)
    scans = [Q3._scan(i + 1, copy.deepcopy(carded), f"repo-{i:02d}", now - timedelta(minutes=i)) for i in range(14)]
    scans.append(Q3._scan(15, empty, "no-ai", now))
    by_id = {s.id: s for s in scans}
    cards = [Q3._card(monkeypatch, s)["card_data"] for s in scans]
    monkeypatch.setattr(scan_list, "get_findings_for_scan_id", lambda scan_id=None, **k: Q3._findings(by_id[scan_id]))
    tile = scan_list.generate_ai_bom_dashboard_data(scans)["card_data"]
    scope = tile["risk_posture_scope"]
    assert scope["targets"] == len(scope["scan_ids"]) == len(scope["names"]) == 15
    assert dict(zip(scope["scan_ids"], scope["names"]))[15] == "no-ai"
    assert cards[-1]["governance_readiness"]["needs_evidence"] > 0  # the no-AI scan's card counts some
    for key in ("pass", "fail", "needs_evidence"):
        assert tile["governance_readiness"][key] == sum(c["governance_readiness"][key] for c in cards), key


# --------------------------------------------------------------------------- Q3-14
def test_the_pdf_catalog_wraps_a_location_at_its_separators(carded, tmp_path):
    from backend.utilities.pdf.report_branding import path_cell_markup

    assert path_cell_markup("third_party/other-vendor-model/pytorch_model.bin") == (
        "third_party/other-vendor-model/<br/>pytorch_model.bin")
    assert path_cell_markup("a&b.py") == "a&amp;b.py"
    text = _pdf_text(carded, tmp_path)
    assert "third_party/other-vendor-model/ pytorch_model.bin" in text or (
        "third_party/other-vendor-model/pytorch_model.bin" in text)
    assert "p ytorch_model.bin" not in text
