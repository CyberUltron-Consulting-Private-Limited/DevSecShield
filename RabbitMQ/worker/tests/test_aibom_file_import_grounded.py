"""The "Analyze AI BOM file" scan is grounded in the uploaded file (QA staging round 3, Q3-02).

Input: SmarterRouter's own CycloneDX AI BOM (``fixtures/smarterrouter-aibom.cdx.json``, the engine's BOM of
github.com/peva3/SmarterRouter: gpt-4o in use and seven weight files with no licence). The LLM is a stub that
returns what the staging LLM returned (a model the file does not hold, with code evidence) next to a finding on a
component the file does hold. Nothing ungrounded survives, the grounded advisory carries no code, and the counts,
SPDX and SARIF come from the file.
"""
import json
import os
import shutil
import sys
from pathlib import Path

WORKER = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AIBOM_SRC = os.path.join(os.path.dirname(os.path.dirname(WORKER)), "aibom", "src")
for p in (WORKER, AIBOM_SRC):
    if p not in sys.path:
        sys.path.insert(0, p)

FIXTURE = Path(__file__).parent / "fixtures" / "smarterrouter-aibom.cdx.json"


def _file_import():
    """``helpers/tools/ai_bom_agent/file_import.py`` loaded by path: the module imports nothing heavy, while the
    ``helpers.tools`` package imports every agent (LangChain and the rest)."""
    import importlib.util

    path = Path(WORKER) / "helpers" / "tools" / "ai_bom_agent" / "file_import.py"
    spec = importlib.util.spec_from_file_location("aibom_file_import_under_test", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

INVENTED = {  # staging scan 92's first finding: Llama-2-13B is in no component of the uploaded file
    "title": "Unpinned Hugging Face model reference",
    "description": "The Hugging Face model `Llama-2-13B` is loaded without a pinned commit hash.",
    "component_name": "Llama-2-13B",
    "component_type": "huggingface_model",
    "location": "router/providers/huggingface.py",
    "snippet": 'model = AutoModel.from_pretrained("meta-llama/Llama-2-13B")',
    "risk_category": "unpinned_model_version",
}
ON_GPT4O = {  # names a component the file holds, with an invented snippet
    "title": "Unpinned OpenAI model reference",
    "description": "gpt-4o is referenced without a dated snapshot.",
    "component_name": "gpt-4o",
    "location": "router/made_up.py",
    "snippet": 'model = OpenAI(model="gpt-4o")  # usage discovered in router/config.py',
    "risk_category": "unpinned_model_version",
    "suggested_fix": "Pin a dated snapshot.",
}


def _upload(tmp_path: Path) -> str:
    path = tmp_path / "upload.cdx.json"
    shutil.copy(FIXTURE, path)
    return str(path)


def test_counts_and_documents_come_from_the_uploaded_bom(tmp_path):
    import_ai_bom_file = _file_import().import_ai_bom_file

    out = import_ai_bom_file(_upload(tmp_path), llm_review=lambda doc: [INVENTED, ON_GPT4O])
    bom = json.loads(FIXTURE.read_text())
    uploaded_models = {c["bom-ref"] for c in bom["components"] if c["type"] == "machine-learning-model"}
    rows = [r for r in out["results"] if r["component_kind"] in ("model", "model_file")]
    assert {r["bom_ref"] for r in rows} == uploaded_models and len(rows) == 8
    cdx = [c for c in out["ai_bom_json"]["components"] if c["type"] == "machine-learning-model"]
    spdx = [g for g in out["ai_bom_spdx"]["@graph"] if g.get("software_primaryPurpose") == "model"]
    assert len(cdx) == len(spdx) == 8
    assert out["ai_bom_sarif"]["version"] == "2.1.0" and out["ai_bom_sarif"]["runs"][0]["results"]
    unlicensed = [r for r in rows if r["license"] == "LicenseRef-not-declared"]
    assert len(unlicensed) == 7
    assert out["ai_bom_scores"]["risk_grade"] == "C"


def test_no_ungrounded_finding_or_code_evidence_survives(tmp_path):
    import_ai_bom_file = _file_import().import_ai_bom_file

    out = import_ai_bom_file(_upload(tmp_path), llm_review=lambda doc: [INVENTED, ON_GPT4O])
    blob = json.dumps(out)
    # Llama-2-13B is only a catalog mention of the file (metadata), never a component: no row and no advisory
    assert "Llama-2-13B" not in json.dumps(out["results"]) and "AutoModel.from_pretrained" not in blob
    assert "router/made_up.py" not in blob and "usage discovered in" not in blob
    assert out["ai_bom_llm_review"] == {"status": "done", "grounded": 1, "dropped_ungrounded": 1,
                                        "basis": "an advisory is kept only when it names a component of the "
                                                 "uploaded AI BOM"}
    row = next(r for r in out["results"] if r["bom_ref"] == "modelref-gpt-4o")
    (adv,) = row["advisories"]
    assert adv["snippet"] == "" and adv["location"] == "router/config.py"
    assert adv["evidence_basis"] == "component of the uploaded AI BOM: modelref-gpt-4o"
    # every row's evidence is the file's: no row carries a snippet the file does not hold
    snippets = {r.get("snippet") for r in out["results"]}
    assert snippets <= {"", None}


def test_a_failing_llm_review_never_changes_the_results(tmp_path):
    import_ai_bom_file = _file_import().import_ai_bom_file

    def boom(doc):
        raise RuntimeError("LLM down")

    with_review = import_ai_bom_file(_upload(tmp_path), llm_review=lambda doc: [])
    failed = import_ai_bom_file(_upload(tmp_path), llm_review=boom)
    assert failed["ai_bom_llm_review"]["status"] == "failed: RuntimeError"
    assert [r["bom_ref"] for r in failed["results"]] == [r["bom_ref"] for r in with_review["results"]]


def test_a_file_that_is_not_cyclonedx_is_refused(tmp_path):
    import pytest
    fi = _file_import()
    NOT_CYCLONEDX, import_ai_bom_file = fi.NOT_CYCLONEDX, fi.import_ai_bom_file

    path = tmp_path / "x.json"
    path.write_text(json.dumps({"spdxVersion": "SPDX-2.3", "packages": []}))
    with pytest.raises(ValueError) as err:
        import_ai_bom_file(str(path), llm_review=lambda doc: [INVENTED])
    assert str(err.value) == NOT_CYCLONEDX


def test_grounding_matches_bom_ref_or_name_only():
    ground_llm_findings = _file_import().ground_llm_findings

    bom = json.loads(FIXTURE.read_text())
    kept, dropped = ground_llm_findings(
        [{"bom_ref": "modelfile-test_model.gguf", "title": "t"}, {"component_name": "WEIGHTS_UP.BIN"},
         {"component_name": "gpt-4"}, {"title": "no component"}], bom)
    assert [k["bom_ref"] for k in kept] == ["modelfile-test_model.gguf",
                                           "modelfile-output/sparse_profile/layer_0/weights_up.bin"]
    assert dropped == 2


# --------------------------------------------------------------------------- review 6184914027 of #549, M3
def _libraries(n: int) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [
        {"type": "library", "bom-ref": f"lib-{i}", "name": f"pkg{i}", "licenses": [{"license": {"id": "MIT"}}]}
        for i in range(n)]}


def test_a_large_bom_imports_without_the_llm_review(tmp_path):
    import time

    fi = _file_import()
    path = tmp_path / "big.cdx.json"
    path.write_text(json.dumps(_libraries(8000)))
    called = []
    start = time.monotonic()
    out = fi.import_ai_bom_file(str(path), llm_review=lambda doc: called.append(1) or [])
    assert time.monotonic() - start < 30
    assert len(out["results"]) == 8000 and called == []
    assert out["ai_bom_llm_review"]["status"] == f"skipped: more than {fi.LLM_REVIEW_MAX_NODES} components"


def test_an_oversized_bom_is_refused_before_any_work(tmp_path):
    import time

    import pytest

    fi = _file_import()
    path = tmp_path / "huge.cdx.json"
    path.write_text(json.dumps(_libraries(10_001)))
    called = []
    start = time.monotonic()
    with pytest.raises(ValueError) as err:
        fi.import_ai_bom_file(str(path), llm_review=lambda doc: called.append(1) or [])
    assert time.monotonic() - start < 5 and called == []
    assert "too large to import: 10,001 components" in str(err.value)


def test_each_import_run_is_its_own_document(tmp_path):
    """Review 6184914027 m4: the worker's task id seeds the serial (same second, two runs)."""
    fi = _file_import()
    a = fi.import_ai_bom_file(_upload(tmp_path), llm_review=None, document_id="task-a")
    b = fi.import_ai_bom_file(_upload(tmp_path), llm_review=None, document_id="task-b")
    assert a["ai_bom_json"]["serialNumber"] != b["ai_bom_json"]["serialNumber"]
