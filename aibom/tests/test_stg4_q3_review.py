"""Review 6235087631 of #556 (stg4 q3), engine side.

M1  a README is a model card only when it states model metadata: a model-specific
    key, or ``license`` / ``name`` with weights in its own folder; a Hugging Face Space
    or dataset README, or a project README, is never one (the repository root gets no
    special pass).
M2  a bom-ref derived from a card's name is a slug, unique and stable, so a heading
    with spaces still gives an SPDX document that conforms to the SHACL model.
m1  a nameless root card takes the name the host passes (an upload's file stem).
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import rdflib
from pyshacl import validate

from aibom.integrations.devsecshield import scan_to_devsecshield

_SHACL = Path(__file__).parent / "fixtures" / "spdx-3.0.1-shacl"


def _write(root: Path, files: dict[str, str | bytes]) -> Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            p.write_bytes(body)
        else:
            p.write_text(body)
    return root


def _models(run: dict) -> list[dict]:
    return [r for r in run["results"] if r["component_kind"] == "model"]


_SPACE = (
    "---\ntitle: Demo Chat\nemoji: 🤖\nsdk: gradio\napp_file: app.py\n"
    "license: mit\n---\n# Demo Chat\n"
)
_DATASET = (
    "---\nlicense: cc-by-4.0\ntask_categories:\n- text-classification\n"
    "pretty_name: Reviews dataset\n---\n# Reviews dataset\n"
)
_PROJECT = "---\nname: my-service\nlayout: default\n---\n# my-service\n"


@pytest.mark.parametrize(
    "files",
    [
        {
            "README.md": _SPACE,
            "app.py": "from openai import OpenAI\nOpenAI().chat.completions.create("
            'model="gpt-4o-mini", messages=[])\n',
        },
        {"README.md": _DATASET, "data/train.csv": "a,b\n1,2\n"},
        {"README.md": _PROJECT, "requirements.txt": "torch==2.4.0\n"},
        # a Space or dataset README is no card even with weights beside it
        {"README.md": _SPACE, "model.safetensors": b"\1" * 64},
        {"README.md": _DATASET, "model.safetensors": b"\1" * 64},
    ],
    ids=["hf-space", "hf-dataset", "project", "space-weights", "dataset-weights"],
)
def test_a_readme_without_model_metadata_is_no_model(tmp_path, files):
    run = scan_to_devsecshield(str(_write(tmp_path, files)), level=4)
    assert not [r for r in _models(run) if r["component_type"] == "local_model"]
    assert run["ai_bom_json"]["metadata"]["component"]["name"] == tmp_path.name


def test_licence_or_name_alone_needs_weights_in_the_readme_folder(tmp_path):
    root = _write(
        tmp_path,
        {
            "README.md": "---\nlicense: apache-2.0\n---\n# tiny\n",
            "models/m/model.safetensors": b"\2" * 64,
        },
    )
    run = scan_to_devsecshield(str(root), level=4)
    # the root has no weights of its own: no card at the root
    assert not [r for r in _models(run) if r["component_type"] == "local_model"]
    (root / "model.safetensors").write_bytes(b"\3" * 64)
    run = scan_to_devsecshield(str(root), level=4)
    card = [r for r in _models(run) if r["component_type"] == "local_model"]
    assert [r["component_name"] for r in card] == ["tiny"]


def test_a_model_specific_key_makes_a_card_without_weights(tmp_path):
    root = _write(
        tmp_path,
        {"README.md": "---\npipeline_tag: text-classification\n---\n# clf\n"},
    )
    run = scan_to_devsecshield(str(root), level=4)
    assert [r["component_name"] for r in _models(run)] == ["clf"]


def _shacl_conforms(spdx: dict) -> tuple[bool, str]:
    ctx = json.loads((_SHACL / "spdx-context.jsonld").read_text())["@context"]
    shapes = rdflib.Graph().parse(_SHACL / "spdx-model.ttl", format="turtle")
    doc = dict(spdx)
    doc["@context"] = ctx
    g = rdflib.Graph().parse(data=json.dumps(doc), format="json-ld")
    conforms, _g, text = validate(
        g, shacl_graph=shapes, ont_graph=shapes, inference="none",
        allow_infos=True, allow_warnings=True,
    )
    return conforms, text


def test_a_spaced_heading_name_gives_a_slug_ref_and_conforming_spdx(tmp_path):
    root = _write(
        tmp_path,
        {
            "models/bert/README.md": "---\nlicense: apache-2.0\n"
            "library_name: transformers\n---\n# BERT Tiny Fine-tuned\n",
            "models/bert/model.safetensors": b"\4" * 64,
            "models/bert2/README.md": "---\nlibrary_name: transformers\n---\n"
            "# BERT Tiny / Fine-tuned!\n",
            "models/bert2/model.safetensors": b"\5" * 64,
        },
    )
    run = scan_to_devsecshield(str(root), level=4)
    cards = {r["component_name"]: r["bom_ref"] for r in _models(run)}
    assert cards["BERT Tiny Fine-tuned"] == "model-bert-tiny-fine-tuned"
    # unique: a second name that slugs alike gets its own ref
    other = cards["BERT Tiny / Fine-tuned!"]
    assert other != cards["BERT Tiny Fine-tuned"]
    assert all(ch.isalnum() or ch in "._-" for ch in other)
    conforms, text = _shacl_conforms(run["ai_bom_spdx"])
    assert conforms, text[:2000]
    # stable: the same tree gives the same refs
    again = {r["component_name"]: r["bom_ref"] for r in _models(
        scan_to_devsecshield(str(root), level=4))}
    assert again == cards


def test_a_nameless_root_card_takes_the_hosts_name(tmp_path):
    root = _write(
        tmp_path,
        {
            "README.md": "---\nlicense: apache-2.0\npipeline_tag: fill-mask\n---\n"
            "Some text before any heading.\n# later heading\n",
            "model.safetensors": b"\6" * 64,
        },
    )
    a = scan_to_devsecshield(str(root), level=4, name="qa4-q3-repo-flat")
    assert [(r["component_name"], r["bom_ref"]) for r in _models(a)] == [
        ("qa4-q3-repo-flat", "model-qa4-q3-repo-flat")
    ]


def test_a_sub_folder_card_never_overrides_the_root_cards_bom_facts(tmp_path):
    """n3: the root card states the BOM-level regulatory facts; a sub-folder card only
    adds ones the root did not state."""
    root = _write(
        tmp_path,
        {
            "MODEL_CARD.md": "---\nname: root-model\nlicense: mit\n"
            "regulatory:\n  device_class: II\n---\n",
            "model.safetensors": b"\7" * 64,
            "sub/MODEL_CARD.md": "---\nname: sub-model\nlicense: mit\n"
            "regulatory:\n  device_class: III\n  fda_product_code: QIH\n---\n",
            "sub/model.safetensors": b"\10" * 64,
        },
    )
    meta = scan_to_devsecshield(str(root), level=4)["ai_bom_json"]["metadata"]
    props = {p["name"]: p["value"] for p in meta.get("properties", [])}
    assert props["regulatory:device_class"] == "II"
    assert props["regulatory:fda_product_code"] == "QIH"
