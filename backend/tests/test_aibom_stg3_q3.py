"""Staging QA round 3, lane q3: AI BOM counts (Q3-03 team tile, Q3-04 weight files).

Q3-04: SmarterRouter ships seven weight files, six of them named alike in two folders
(``layer_0`` / ``layer_1``). Every surface counts every model component of the BOM: the
results card, the list row, the PDF and the CycloneDX file say Models 8, Unlicensed 7.

Q3-03 (Rule P): the team AI BOM tile reads the latest successful scan of each target, as
its risk posture does, so every figure on it is the sum of those scans' results cards (it
counted every historical scan: Unlicensed 20 against 5).

Run (from backend/): python -m pytest tests/test_aibom_stg3_q3.py -q
"""
from __future__ import annotations

import copy
import io
import pathlib
import sys
import types
from datetime import datetime, timedelta, timezone

import pypdf
import pytest

_AIBOM_SRC = pathlib.Path(__file__).resolve().parents[2] / "aibom" / "src"
_LAYERS = ("layer_0", "layer_1")
_NAMES = ("weights_down.bin", "weights_gate.bin", "weights_up.bin")


def _engine():
    """``scan_to_devsecshield`` from aibom/src, without leaking the package into sys.modules."""
    saved = {k: sys.modules.pop(k) for k in list(sys.modules) if k == "aibom" or k.startswith("aibom.")}
    sys.path.insert(0, str(_AIBOM_SRC))
    try:
        from aibom.integrations.devsecshield import scan_to_devsecshield
    finally:
        sys.path.remove(str(_AIBOM_SRC))
    return scan_to_devsecshield, saved


def _restore(saved: dict) -> None:
    for k in [k for k in sys.modules if k == "aibom" or k.startswith("aibom.")]:
        del sys.modules[k]
    sys.modules.update(saved)


def _smarter_router_like(root: pathlib.Path) -> pathlib.Path:
    for i, layer in enumerate(_LAYERS):
        d = root / "output" / "sparse_profile" / layer
        d.mkdir(parents=True)
        for j, name in enumerate(_NAMES):
            (d / name).write_bytes(bytes([i * 16 + j]) * 512)
    (root / "test_model.gguf").write_bytes(b"GGUF" + b"\0" * 60)
    (root / "app.py").write_text('from openai import OpenAI\nc = OpenAI()\nc.chat.completions.create(model="gpt-4o", '
                                 'messages=[])\n')
    return root


@pytest.fixture(scope="module")
def smarter(tmp_path_factory) -> dict:
    scan, saved = _engine()
    try:
        return scan(str(_smarter_router_like(tmp_path_factory.mktemp("smarter"))), level=4)
    finally:
        _restore(saved)


@pytest.fixture(scope="module")
def other(tmp_path_factory) -> dict:
    root = tmp_path_factory.mktemp("other")
    (root / "app.py").write_text('import anthropic\nc = anthropic.Anthropic()\nc.messages.create(model="claude-opus-4-1", '
                                 'max_tokens=10, messages=[])\n')
    (root / "w.safetensors").write_bytes(b"\7" * 64)
    scan, saved = _engine()
    try:
        return scan(str(root), level=4)
    finally:
        _restore(saved)


def _scan(scan_id: int, payload: dict, repo: str, when: datetime):
    return types.SimpleNamespace(id=scan_id, scan_status="success", scan_type="ai_bom", title=repo, scan_data=payload,
                                 scan_metadata={"repo_url": f"https://github.com/acme/{repo}", "branch": "main"},
                                 created_at=when, last_updated=when, credit_consumed=1.0, info=None,
                                 owner_user=types.SimpleNamespace(email="qa@example.com", full_name="QA", first_name="Q",
                                                                  last_name="A"))


def _card(monkeypatch, scan) -> dict:
    from backend.utilities.dashboard import scan as dashboard

    monkeypatch.setattr(dashboard, "get_findings_for_scan_id", lambda *a, **k: _findings(scan))
    return dashboard.generate_scan_dashboard("ai_bom", scan_object=scan)


def _findings(scan) -> list:
    return [{"_id": f"{scan.id}-{i}", "finding_data": row, "finding_status": "not_started"}
            for i, row in enumerate(scan.scan_data["results"])]


# --------------------------------------------------------------------------- Q3-04
def test_card_list_row_pdf_and_cyclonedx_count_every_weight_file(monkeypatch, tmp_path, smarter):
    from backend.utilities.db.scan_list_item import return_ai_bom_list_item
    from backend.utilities.pdf.ai_bom_pdf import generate_pdf

    scan = _scan(1, smarter, "SmarterRouter", datetime.now(timezone.utc))
    card = _card(monkeypatch, scan)["card_data"]
    cdx = [c for c in smarter["ai_bom_json"]["components"] if c["type"] == "machine-learning-model"]
    assert (card["total_models"], card["total_unlicensed_assets"], len(cdx)) == (8, 7, 8)
    assert return_ai_bom_list_item(scan)["risk_data"]["total_models"] == 8
    out = tmp_path / "r.pdf"
    generate_pdf(smarter, str(out))
    text = " ".join(" ".join(p.extract_text() or "" for p in pypdf.PdfReader(io.BytesIO(out.read_bytes())).pages).split())
    assert "Models 8 (1 in use, 7 weight files)" in text


def test_a_stored_row_without_bom_ref_keeps_the_name_rule(monkeypatch, smarter):
    payload = copy.deepcopy(smarter)
    for row in payload["results"]:
        row.pop("bom_ref", None)
    card = _card(monkeypatch, _scan(1, payload, "SmarterRouter", datetime.now(timezone.utc)))["card_data"]
    assert card["total_models"] == 5  # gpt-4o, test_model.gguf and the three distinct weight names


# --------------------------------------------------------------------------- Q3-03
def test_team_tile_is_the_sum_of_the_latest_scan_of_each_target(monkeypatch, smarter, other):
    from backend.utilities.dashboard import scan_list

    now = datetime.now(timezone.utc)
    older = copy.deepcopy(smarter)  # an older scan of the same target, with an extra unlicensed weight file
    extra = copy.deepcopy(next(r for r in older["results"] if r["component_kind"] == "model_file"))
    extra.update(bom_ref="modelfile-old/extra.bin", component_name="extra.bin", location="old/extra.bin")
    older["results"].append(extra)
    scans = [_scan(1, older, "SmarterRouter", now - timedelta(days=2)), _scan(2, smarter, "SmarterRouter", now),
             _scan(3, other, "other", now - timedelta(days=1))]
    current = [scans[1], scans[2]]
    cards = [_card(monkeypatch, s) for s in current]
    by_id = {s.id: s for s in scans}
    monkeypatch.setattr(scan_list, "get_findings_for_scan_id", lambda scan_id=None, **k: _findings(by_id[scan_id]))
    team = scan_list.generate_ai_bom_dashboard_data(scans)
    tile = team["card_data"]

    def total(key):
        return sum(c["card_data"][key] for c in cards)

    for key in ("total_ai_assets", "total_models", "total_unlicensed_assets", "total_high_risk_assets"):
        assert tile[key] == total(key), (key, tile[key], total(key))
    assert tile["total_models"] == 8 + cards[1]["card_data"]["total_models"]
    readiness = [c["card_data"]["governance_readiness"] for c in cards]
    assert tile["governance_readiness"]["pass"] == sum(r["pass"] for r in readiness)
    assert tile["governance_readiness"]["fail"] == sum(r["fail"] for r in readiness)
    remediation = team["remediation_actions_required"]["total_findings"]
    assert remediation == sum(c["remediation_actions_required"]["total_findings"] for c in cards)
    assert sum(team["severity_distribution"].values()) == sum(sum(c["severity_distribution"].values()) for c in cards)
