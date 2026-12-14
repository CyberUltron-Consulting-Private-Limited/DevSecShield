"""Staging QA round 3, lane q3 (Q3-04 / Q3-05): every weight file is a component, and
the regulatory checks judge every model component the BOM lists.

SmarterRouter ships ``output/sparse_profile/layer_{0,1}/weights_{down,gate,up}.bin``
and ``test_model.gguf``: seven weight files. Keyed by name, the BOM kept four, and
the licence / model-card / integrity checks read only the one model in use
("all 1 model(s)").
"""

from __future__ import annotations

import json
from pathlib import Path

from aibom.compliance import engine as compliance
from aibom.integrations.devsecshield import scan_to_devsecshield
from aibom.scan.pipeline import scan_repo

_LAYERS = ("layer_0", "layer_1")
_NAMES = ("weights_down.bin", "weights_gate.bin", "weights_up.bin")


def _smarter_router_like(root: Path) -> Path:
    for i, layer in enumerate(_LAYERS):
        d = root / "output" / "sparse_profile" / layer
        d.mkdir(parents=True)
        for j, name in enumerate(_NAMES):
            (d / name).write_bytes(bytes([i * 16 + j]) * 512)
    (root / "test_model.gguf").write_bytes(b"GGUF" + b"\0" * 60)
    (root / "app.py").write_text(
        "from openai import OpenAI\nc = OpenAI()\n"
        'c.chat.completions.create(model="gpt-4o", messages=[])\n'
    )
    return root


def test_every_weight_file_is_listed_with_its_own_hash(tmp_path: Path) -> None:
    result = scan_repo(_smarter_router_like(tmp_path), level=1)
    files = [c for c in result.components if c.kind == "model_file"]
    sources = sorted(c.properties["discovery:source"] for c in files)
    assert sources == sorted(
        [f"output/sparse_profile/{lay}/{n}" for lay in _LAYERS for n in _NAMES]
        + ["test_model.gguf"]
    )
    assert len({c.bom_ref for c in files}) == 7
    assert len({c.hashes[0].content for c in files}) == 7
    assert "modelfile-test_model.gguf" in {c.bom_ref for c in files}


def test_cyclonedx_spdx_and_results_count_eight_models(tmp_path: Path) -> None:
    out = scan_to_devsecshield(str(_smarter_router_like(tmp_path)), level=4)
    cdx = [
        c
        for c in out["ai_bom_json"]["components"]
        if c["type"] == "machine-learning-model"
    ]
    spdx = [
        g
        for g in out["ai_bom_spdx"]["@graph"]
        if g.get("software_primaryPurpose") == "model"
    ]
    rows = [r for r in out["results"] if r["component_kind"] in ("model", "model_file")]
    assert len(cdx) == len(spdx) == len(rows) == 8
    assert len({r["bom_ref"] for r in rows}) == 8


def _req(out: dict, fw: str, rid: str) -> dict:
    return next(
        q for q in out["ai_bom_compliance"][fw]["requirements"] if q["id"] == rid
    )


def test_checks_judge_every_model_component(tmp_path: Path) -> None:
    out = scan_to_devsecshield(str(_smarter_router_like(tmp_path)), level=4)
    t10 = _req(out, "cert_in_aibom", "T10-Model-Licensing-Information")
    card_rbi = _req(out, "rbi_free_ai", "FREEAI-16-1")
    card_eu = _req(out, "eu_ai_act_annexIV", "EUAIACT-9")
    integrity = _req(out, "eu_ai_act_annexIV", "EUAIACT-8")
    # the seven weight files declare no licence and carry no model card
    assert t10["verdict"] == "fail" and "7/8 model(s)" in t10["evidence"], t10
    assert (
        card_rbi["verdict"] == "fail" and "7 of 8 model(s)" in card_rbi["evidence"]
    ), card_rbi
    assert card_eu["verdict"] == "fail" and "7 of 8 model(s)" in card_eu["evidence"], (
        card_eu
    )
    # every weight file carries a SHA-256: only the hosted gpt-4o has no hash
    assert (
        integrity["verdict"] == "fail" and "1 of 8 model(s)" in integrity["evidence"]
    ), integrity
    assert integrity["refs"] == ["modelref-gpt-4o"]
    assert len(card_eu["refs"]) == 7 and all(
        r.startswith("modelfile-") for r in card_eu["refs"]
    )


def test_licensed_carded_weights_pass() -> None:
    """A weight file a licensed, carded model depends on takes that model's licence and
    card (``examples/no-phi-model``: MIT model card, ``model.safetensors``)."""
    root = Path(__file__).resolve().parents[1] / "examples" / "no-phi-model"
    result = scan_repo(root, level=1)
    compliance.run_all(result)
    doc = json.loads(json.dumps(result.compliance, default=str))
    t10 = next(
        q
        for q in doc["cert_in_aibom"]["requirements"]
        if q["id"] == "T10-Model-Licensing-Information"
    )
    card = next(
        q for q in doc["eu_ai_act_annexIV"]["requirements"] if q["id"] == "EUAIACT-9"
    )
    integrity = next(
        q for q in doc["eu_ai_act_annexIV"]["requirements"] if q["id"] == "EUAIACT-8"
    )
    assert t10["verdict"] == "pass" and "all 2 model(s)" in t10["evidence"], t10
    assert "modelfile-model.safetensors" in t10["refs"]
    assert (
        card["verdict"] == "pass" and "modelfile-model.safetensors" in card["refs"]
    ), card
    assert (
        integrity["verdict"] == "pass"
        and "every one of 2 model(s)" in integrity["evidence"]
    ), integrity
