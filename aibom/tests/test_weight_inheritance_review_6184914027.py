"""Review 6184914027 of #549, M2: a weight file takes a model card's licence and card
only when it is that model's own (the card's folder, its weight-variant sub-folders, or
named by the card / config.json). A vendored third-party weight with no licence fails
the licence and model-card checks."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from aibom.compliance import engine as compliance
from aibom.scan.pipeline import scan_repo

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "no-phi-model"
VENDORED = "modelfile-third_party/other-vendor-model/pytorch_model.bin"


def _req(result, fw: str, rid: str) -> dict:
    doc = json.loads(json.dumps(result.compliance, default=str))
    return next(q for q in doc[fw]["requirements"] if q["id"] == rid)


def _repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    shutil.copytree(EXAMPLE, root, ignore=shutil.ignore_patterns("expected"))
    vend = root / "third_party" / "other-vendor-model"
    vend.mkdir(parents=True)
    (vend / "pytorch_model.bin").write_bytes(b"\5" * 64)
    (root / "onnx").mkdir()
    (root / "onnx" / "model_quantized.onnx").write_bytes(b"\6" * 64)
    return root


def test_a_vendored_weight_does_not_take_the_root_card(tmp_path: Path) -> None:
    result = scan_repo(_repo(tmp_path), level=1)
    compliance.run_all(result)
    model = next(c for c in result.components if c.kind == "model")
    linked = {e.dst for e in result.out_edges(model.bom_ref)}
    assert "modelfile-model.safetensors" in linked
    assert "modelfile-onnx/model_quantized.onnx" in linked  # the card's own variant
    assert VENDORED not in linked
    t10 = _req(result, "cert_in_aibom", "T10-Model-Licensing-Information")
    assert t10["verdict"] == "fail" and t10["refs"] == [VENDORED], t10
    for fw, rid in (("rbi_free_ai", "FREEAI-16-1"), ("eu_ai_act_annexIV", "EUAIACT-9")):
        req = _req(result, fw, rid)
        assert req["verdict"] == "fail" and req["refs"] == [VENDORED], (rid, req)
    assert any(
        f.code == "MODEL_FILE_NO_LICENSE" and f.target == VENDORED for f in result.flags
    )


def test_a_weight_the_card_names_is_the_models(tmp_path: Path) -> None:
    root = _repo(tmp_path)
    card = root / "MODEL_CARD.md"
    card.write_text(
        card.read_text()
        + "\nWeights: third_party/other-vendor-model/pytorch_model.bin\n"
    )
    result = scan_repo(root, level=1)
    model = next(c for c in result.components if c.kind == "model")
    assert VENDORED in {e.dst for e in result.out_edges(model.bom_ref)}
