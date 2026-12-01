"""Pre-staging QA round 3 (local stack 3) on D5, the AI BOM: N3, N4 (engine), N19.

N3: CycloneDX listed 108 models and SPDX 104 for peva3/SmarterRouter, the results
page 5: every model NAME found in a catalog, a document or a test was emitted as a
model component. One rule now: a model component is a model the code uses (a call
site, a served_by link) or a weight file; a name only listed in a catalog / doc /
test is evidence, kept as a "declared model" list in the BOM metadata (CycloneDX
``aibom:modelMention`` properties, an SPDX Annotation), never a component. So the
results page, the PDF, CycloneDX and SPDX count the same models.

N4: four weight files with no declared licence scored 14 / A "Low risk" with nothing
flagged. A weight file no model card in the repository covers now raises
``MODEL_FILE_NO_LICENSE`` (medium, as a library that declares no licence), so it
counts in the posture per the band table and as unlicensed, with the reason.

N19: "0/17 findings resolved" with no flag: each row now carries its ``flag_codes``,
so the remediation progress counts flagged rows only.
"""

from __future__ import annotations

import json
import pathlib

import pytest

from aibom.integrations.devsecshield import scan_to_devsecshield

_ROUTER = {
    "requirements.txt": "openai\n",
    "router/config.py": (
        "from openai import OpenAI\n"
        "client = OpenAI()\n"
        "def ask(q):\n"
        "    return client.chat.completions.create(model='gpt-4o', messages=[q])\n"
    ),
    # a supported-models catalog and a changelog: names, not models the code uses
    "data/models.example.yaml": (
        "models:\n  - claude-3-5-sonnet\n  - gemini-2.0-flash\n  - mistral-large\n"
    ),
    "CHANGELOG.md": "Added claude-3-opus and command-r-plus to the routing table.\n",
    "tests/test_router.py": (
        "def test_x():\n    assert route('llama3:8b') == 'llama3:8b'\n"
    ),
}


def _write(root: pathlib.Path, files: dict[str, str | bytes]) -> pathlib.Path:
    for rel, body in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            p.write_bytes(body)
        else:
            p.write_text(body)
    return root


@pytest.fixture()
def router(tmp_path: pathlib.Path) -> dict:
    files: dict[str, str | bytes] = dict(_ROUTER)
    files["output/layer_0/weights_up.bin"] = b"\x00" * 64
    files["test_model.gguf"] = b"GGUF" + b"\x00" * 60
    return scan_to_devsecshield(_write(tmp_path / "repo", files), level=4)


def _props(comp: dict) -> dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties") or []}


def _page_models(out: dict) -> int:
    """The results page's count (backend is_model_asset: a model row, a weight file)."""
    return sum(
        1
        for r in out["results"]
        if r["component_kind"] == "model"
        or r["component_type"]
        in {"local_model_file", "self_hosted_model", "embedding_model"}
    )


def test_n3_cyclonedx_lists_only_models_in_use_and_weight_files(router: dict) -> None:
    bom = router["ai_bom_json"]
    models = [c for c in bom["components"] if c["type"] == "machine-learning-model"]
    names = sorted(c["name"] for c in models)
    assert names == ["gpt-4o", "test_model.gguf", "weights_up.bin"], names
    for c in models:
        assert _props(c).get("model:reference_type") not in ("catalog", "test")
    # the catalog / doc / test names are evidence in the metadata, not components
    mentions = [
        json.loads(p["value"])
        for p in bom["metadata"]["properties"]
        if p["name"] == "aibom:modelMention"
    ]
    listed = {m["name"] for m in mentions}
    assert {"claude-3-5-sonnet", "claude-3-opus", "gemini-2.0-flash"} <= listed
    assert all(
        m["reference_type"] in ("catalog", "test") and m["location"] for m in mentions
    )
    # no dependency entry names a model that is not a component
    refs = {c["bom-ref"] for c in bom["components"]} | {
        s["bom-ref"] for s in bom.get("services") or []
    }
    for dep in bom.get("dependencies") or []:
        assert dep["ref"] in refs
        assert set(dep.get("dependsOn") or []) <= refs


def test_n3_spdx_models_equal_cyclonedx_and_page(router: dict) -> None:
    graph = router["ai_bom_spdx"]["@graph"]
    spdx_models = sorted(
        g["name"] for g in graph if g.get("software_primaryPurpose") == "model"
    )
    cdx_models = sorted(
        c["name"]
        for c in router["ai_bom_json"]["components"]
        if c["type"] == "machine-learning-model"
    )
    assert spdx_models == cdx_models
    assert _page_models(router) == len(cdx_models) == 3
    # the declared names survive as one annotation on the document
    notes = [g for g in graph if g.get("type") == "Annotation"]
    assert len(notes) == 1 and "claude-3-opus" in notes[0]["statement"]
    ids = {g.get("spdxId") for g in graph}
    for rel in (g for g in graph if g.get("type") == "Relationship"):
        assert rel["from"] in ids and set(rel["to"]) <= ids


def test_n3_graph_has_no_mention_nodes(router: dict) -> None:
    kinds = [n for n in router["ai_bom_graph"]["nodes"] if n["kind"] == "model"]
    assert [n["label"] for n in kinds] == ["gpt-4o"]
    ids = {n["id"] for n in router["ai_bom_graph"]["nodes"]}
    for e in router["ai_bom_graph"]["edges"]:
        assert e["source"] in ids and e["target"] in ids


def test_n4_unlicensed_weight_files_are_flagged_and_scored(router: dict) -> None:
    rows = {r["title"]: r for r in router["results"]}
    for name in ("weights_up.bin", "test_model.gguf"):
        row = rows[name]
        assert row["license"] == "LicenseRef-not-declared"
        assert row["flag_codes"] == ["MODEL_FILE_NO_LICENSE"]
        assert row["impact"] == "Medium"
        assert row["risk_category"] == "license_compliance_gap"
        assert "no licence" in row["description"].lower()
    scores = router["ai_bom_scores"]
    assert scores["severity_counts"]["medium"] == 2
    # the band table: a Medium keeps the score in 15-49, never A "Low risk"
    assert 15 <= scores["risk_normalized"] <= 49
    assert scores["risk_grade"] in ("B", "C")


def test_n4_weight_file_of_a_licensed_model_card_is_not_unlicensed(
    tmp_path: pathlib.Path,
) -> None:
    repo = _write(
        tmp_path / "hf",
        {
            "MODEL_CARD.md": (
                "---\nname: tiny-vit\nversion: \"1.0\"\nlicense: Apache-2.0\n---\n"
            ),
            "config.json": '{"architectures": ["ViTClassifier"]}',
            "model.safetensors": b"\x00" * 64,
        },
    )
    out = scan_to_devsecshield(repo, level=4)
    row = next(r for r in out["results"] if r["title"] == "model.safetensors")
    assert "MODEL_FILE_NO_LICENSE" not in row["flag_codes"]
    assert row["license"] == "Apache-2.0"


def test_n19_rows_carry_their_flag_codes(router: dict) -> None:
    flagged = [r for r in router["results"] if r["flag_codes"]]
    clean = [r for r in router["results"] if not r["flag_codes"]]
    assert len(flagged) == 2 and clean
    assert all(r["flag_codes"] == [] for r in clean)


def _sbom(deps: list[dict]) -> dict:
    comps = [
        {"bom-ref": f"pkg:pypi/p{i}@1.0", "type": "library", "name": f"p{i}",
         "version": "1.0", "purl": f"pkg:pypi/p{i}@1.0"}
        for i in range(3)
    ]
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "metadata": {"component": {"bom-ref": "root", "name": "app"}},
        "components": comps, "dependencies": deps,
    }


def test_n20_a_flat_sbom_graph_is_partial_not_a_pass() -> None:
    """QA3 N20: every component hangs off the subject, none has relationships of its
    own: NTIA-5 / CERT-In T5 dependencies are partial (attestable), never a pass."""
    from aibom.sbom.compliance import run_sbom_compliance

    refs = [f"pkg:pypi/p{i}@1.0" for i in range(3)]
    flat = run_sbom_compliance(
        [], sbom_json=_sbom([{"ref": "root", "dependsOn": refs}])
    )

    def verdict(result: dict, fw: str, rid: str) -> dict:
        return next(r for r in result[fw]["requirements"] if r["id"] == rid)

    ntia = verdict(flat, "ntia_minimum_elements", "NTIA-5")
    assert ntia["verdict"] == "not_bom_evidenceable" and "flat" in ntia["evidence"]
    cert = verdict(flat, "cert_in_sbom", "T5-Component-Dependencies")
    assert cert["verdict"] == "not_bom_evidenceable" and "flat" in cert["evidence"]
    # a real graph (p0 -> p1 -> p2) still passes
    real = run_sbom_compliance([], sbom_json=_sbom([
        {"ref": "root", "dependsOn": [refs[0]]},
        {"ref": refs[0], "dependsOn": [refs[1]]},
        {"ref": refs[1], "dependsOn": [refs[2]]},
        {"ref": refs[2]},
    ]))
    assert verdict(real, "ntia_minimum_elements", "NTIA-5")["verdict"] == "pass"
