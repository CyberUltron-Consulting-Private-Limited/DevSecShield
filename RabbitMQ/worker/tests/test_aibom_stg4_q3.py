"""Staging QA round 4, lane q3, on the worker (AI BOM).

N1: a zip with one top-level folder (GitHub "Download ZIP") scanned from the extraction directory lost the root model
card and requirements.txt, and every location carried the folder's name (scan 118 flat vs 119 one folder). The worker
now moves that folder's content up before the scan: the flat and the wrapped upload of one repository give identical
results, with locations relative to the repository's root.
N6: an uploaded AI BOM above the import caps (or not JSON / not CycloneDX) is refused at the estimate, before any
credit is charged; it was refused only after Start.
"""
import importlib.util
import json
import random
import string
import sys
import zipfile
from pathlib import Path

import pytest

WORKER = Path(__file__).resolve().parents[1]
AIBOM_SRC = WORKER.parents[1] / "aibom" / "src"
for p in (str(WORKER), str(AIBOM_SRC)):
    if p not in sys.path:
        sys.path.insert(0, p)


def _by_path(name: str, rel: str):
    """A worker module loaded by path: the ``helpers`` packages import every agent (LangChain and the rest)."""
    spec = importlib.util.spec_from_file_location(name, WORKER / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ARCHIVE = _by_path("archive_root_under_test", "helpers/context/archive_root.py")
FILE_IMPORT = _by_path("aibom_file_import_under_test_stg4", "helpers/tools/ai_bom_agent/file_import.py")


def _fake_aws_key() -> str:
    rnd = random.SystemRandom()
    while True:
        body = "".join(rnd.choice(string.ascii_uppercase + string.digits) for _ in range(16))
        if "EXAMPLE" not in body:
            return "AKIA" + body


def _repo(root: Path) -> Path:
    """The QA repository's shape (qa4-q3-repo): a root model card, requirements.txt, config.json, root weights,
    layer folders, a vendored model and application code with a fake key."""
    files = {
        "MODEL_CARD.md": "---\nname: qa4-q3-tiny-model\nlicense: apache-2.0\nlibrary_name: transformers\n---\n# tiny\n",
        "README.md": "# qa4-q3 test repo\n",
        "requirements.txt": "openai==1.40.0\ntransformers==4.44.0\ntorch==2.4.0\n",
        "config.json": json.dumps({"model_type": "bert", "architectures": ["BertModel"]}),
        "src/app.py": 'import openai\nc = openai.OpenAI()\nc.chat.completions.create(model="gpt-4o-mini", messages=[])\n',
        "src/aws_job.py": f'AWS_ACCESS_KEY_ID = "{_fake_aws_key()}"\n',
    }
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    for rel, n in (("model.safetensors", 2048), ("layer_0/weights_up.bin", 512), ("layer_1/weights_up.bin", 512),
                   ("third_party/other-vendor-model/pytorch_model.bin", 1024)):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_bytes(bytes([n % 251]) * n)
    return root


def _zip(src: Path, out: Path, prefix: str) -> Path:
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        if prefix:
            zf.writestr(prefix + "/", "")
        for p in sorted(src.rglob("*")):
            if p.is_file():
                zf.write(p, f"{prefix}/{p.relative_to(src).as_posix()}" if prefix else p.relative_to(src).as_posix())
    return out


def _extract(archive: Path, dest: Path) -> Path:
    dest.mkdir()
    with zipfile.ZipFile(archive) as zf:
        zf.extractall(dest)
    return dest


def _comparable(run: dict) -> dict:
    """What a customer sees, without the run-specific identity (serial, time, subject name)."""
    bom = run["ai_bom_json"]
    return {
        "results": sorted(json.dumps(r, sort_keys=True) for r in run["results"]),
        "compliance": json.dumps(run["ai_bom_compliance"], sort_keys=True),
        "scores": json.dumps(run["ai_bom_scores"], sort_keys=True),
        "components": json.dumps(bom["components"], sort_keys=True),
        "dependencies": json.dumps(bom.get("dependencies"), sort_keys=True),
    }


# --------------------------------------------------------------------------- N1
def test_flat_and_one_folder_zips_scan_the_same(tmp_path):
    from aibom.integrations.devsecshield import scan_to_devsecshield

    repo = _repo((tmp_path / "qa4-q3-repo"))
    flat = _extract(_zip(repo, tmp_path / "flat.zip", ""), tmp_path / "x_flat")
    wrapped = _extract(_zip(repo, tmp_path / "top.zip", "qa4-q3-repo"), tmp_path / "x_top")
    assert ARCHIVE.hoist_single_root(flat) is None
    assert ARCHIVE.hoist_single_root(wrapped) == "qa4-q3-repo"
    assert sorted(p.name for p in wrapped.iterdir()) == sorted(p.name for p in flat.iterdir())
    a = scan_to_devsecshield(str(flat), level=4, name="qa4-q3-repo")
    b = scan_to_devsecshield(str(wrapped), level=4, name="qa4-q3-repo")
    assert _comparable(a) == _comparable(b)
    rows = {(r["component_name"], r["location"]) for r in b["results"]}
    # the root card, requirements.txt and root weights are read, and no location carries the folder's name
    assert ("qa4-q3-tiny-model", "MODEL_CARD.md") in rows
    assert {"torch", "transformers"} <= {r["component_name"] for r in b["results"] if r["component_kind"] == "framework"}
    assert not [loc for _n, loc in rows if loc.startswith("qa4-q3-repo/")]
    model_file = next(r for r in b["results"] if r["location"] == "model.safetensors")
    assert model_file["license"] == "Apache-2.0"


def test_only_a_lone_folder_is_moved_up(tmp_path):
    two = tmp_path / "two"
    (two / "a").mkdir(parents=True)
    (two / "b").mkdir()
    assert ARCHIVE.hoist_single_root(two) is None
    with_file = tmp_path / "file"
    (with_file / "a").mkdir(parents=True)
    (with_file / "README.md").write_text("x")
    assert ARCHIVE.hoist_single_root(with_file) is None
    # macOS Finder litter is not a second entry; a child named like the folder survives the move
    mac = tmp_path / "mac"
    (mac / "repo" / "repo").mkdir(parents=True)
    (mac / "repo" / "repo" / "x.py").write_text("x")
    (mac / "__MACOSX").mkdir()
    assert ARCHIVE.hoist_single_root(mac) == "repo"
    assert (mac / "repo" / "x.py").read_text() == "x"
    assert not [p for p in mac.iterdir() if p.name.startswith(".hoist-")]


def test_repo_name_keeps_no_token():
    assert ARCHIVE.repo_name_of("https://x-access-token:secret@github.com/o/SmarterRouter.git") == "SmarterRouter"
    assert ARCHIVE.repo_name_of("git@github.com:o/pocketpaw.git") == "pocketpaw"
    assert ARCHIVE.repo_name_of(None) is None


def test_the_agent_scans_a_wrapped_zip_from_the_repository_root(tmp_path, monkeypatch):
    """The AI BOM agent of a zip upload (the worker's own dependencies, as in CI)."""
    pytest.importorskip("langchain_core")
    from helpers.tools.ai_bom_agent import main as aibom_main

    repo = _repo(tmp_path / "qa4-q3-repo")
    extracted = _extract(_zip(repo, tmp_path / "top.zip", "qa4-q3-repo"), tmp_path / "x")
    monkeypatch.setattr(aibom_main, "get_directory_from_zip_context", lambda _zip: str(extracted))
    agent = aibom_main.AIBOMAgent(zip_context=object())
    assert agent.repo_name == "qa4-q3-repo"
    assert (Path(agent.directory) / "MODEL_CARD.md").is_file()
    assert Path(agent.directory) == extracted


# --------------------------------------------------------------------------- N6
def test_an_oversized_bom_is_refused_before_any_charge(tmp_path):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "components": [{"type": "library", "name": f"c{i}", "bom-ref": f"c{i}"} for i in range(10_008)]}
    path = tmp_path / "big.cdx.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="too large to import"):
        FILE_IMPORT.check_upload(str(path))
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ValueError, match="not valid JSON"):
        FILE_IMPORT.check_upload(str(bad))
    other = tmp_path / "spdx.json"
    other.write_text(json.dumps({"spdxVersion": "SPDX-2.3"}))
    with pytest.raises(ValueError, match="not a CycloneDX"):
        FILE_IMPORT.check_upload(str(other))
    ok = tmp_path / "ok.json"
    ok.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}))
    assert FILE_IMPORT.check_upload(str(ok))["bomFormat"] == "CycloneDX"


def test_the_estimate_checks_the_upload():
    """The estimate (AIBOMAgent.estimate_credits_required) runs the import's checks on an uploaded file."""
    src = (WORKER / "helpers/tools/ai_bom_agent/main.py").read_text()
    body = src[src.index("def estimate_credits_required"):]
    assert "check_upload(str(self.ai_bom_json_file))" in body.split("credits_from_llm_enrichment = 0.01")[0]


# --------------------------------------------------------------------------- review 6235087631 of #556
def test_two_uploads_of_one_flat_zip_name_the_model_alike(tmp_path):
    """m1: a nameless root card in a flat upload is named after the upload's file, never the extraction folder."""
    from aibom.integrations.devsecshield import scan_to_devsecshield

    repo = tmp_path / "src-repo"
    repo.mkdir()
    (repo / "README.md").write_text("---\nlicense: apache-2.0\npipeline_tag: fill-mask\n---\nNo heading first.\n")
    (repo / "model.safetensors").write_bytes(b"\7" * 128)
    archive = _zip(repo, tmp_path / "qa4-q3-repo-flat.zip", "")
    names = set()
    for i in range(2):
        dest = _extract(archive, tmp_path / f"repo_x{i}")
        name = ARCHIVE.hoist_single_root(dest) or ARCHIVE.upload_stem("qa4-q3-repo-flat.zip")
        run = scan_to_devsecshield(str(dest), level=4, name=name)
        names.add(tuple((r["component_name"], r["bom_ref"]) for r in run["results"] if r["component_kind"] == "model"))
    assert names == {(("qa4-q3-repo-flat", "model-qa4-q3-repo-flat"),)}
    assert ARCHIVE.upload_stem("C:\\Users\\me\\repo.tar.gz") == "repo"
    assert ARCHIVE.upload_stem(None) is None


def test_a_lone_source_folder_is_kept_and_litter_never_collides(tmp_path):
    """n2: a zip of ``src/`` alone keeps ``src/`` in its locations; the folder's own ``.DS_Store`` / ``__MACOSX`` move
    up whole once the top-level litter is gone."""
    src_only = tmp_path / "srconly"
    (src_only / "src").mkdir(parents=True)
    (src_only / "src" / "app.py").write_text("x = 1\n")
    assert ARCHIVE.hoist_single_root(src_only) is None
    repo_src = tmp_path / "reposrc"
    (repo_src / "src").mkdir(parents=True)
    (repo_src / "src" / "README.md").write_text("# a repository named src\n")
    assert ARCHIVE.hoist_single_root(repo_src) == "src"
    mac = tmp_path / "mac2"
    (mac / "repo" / "__MACOSX").mkdir(parents=True)
    (mac / "repo" / "__MACOSX" / "inner").write_text("inner")
    (mac / "repo" / ".DS_Store").write_text("inner-ds")
    (mac / "__MACOSX").mkdir()
    (mac / "__MACOSX" / "outer").write_text("outer")
    (mac / ".DS_Store").write_text("outer-ds")
    assert ARCHIVE.hoist_single_root(mac) == "repo"
    assert (mac / ".DS_Store").read_text() == "inner-ds"
    assert sorted(p.name for p in (mac / "__MACOSX").iterdir()) == ["inner"]


def test_a_failed_hoist_leaves_no_extracted_upload(tmp_path, monkeypatch):
    """n2: if moving the folder up fails, the agent deletes the extracted upload before it raises."""
    pytest.importorskip("langchain_core")
    from helpers.tools.ai_bom_agent import main as aibom_main

    extracted = tmp_path / "x"
    (extracted / "repo").mkdir(parents=True)
    (extracted / "repo" / "README.md").write_text("x")
    monkeypatch.setattr(aibom_main, "get_directory_from_zip_context", lambda _zip: str(extracted))

    def boom(_d):
        raise OSError("disk full")

    monkeypatch.setattr(aibom_main, "hoist_single_root", boom)
    with pytest.raises(ValueError, match="disk full"):
        aibom_main.AIBOMAgent(zip_context=object())
    assert not extracted.exists()


def test_the_zip_context_carries_the_upload_name():
    pytest.importorskip("git")
    pytest.importorskip("langchain_core")
    from helpers.context.scan_context import validate_dict_with_zip_context

    ctx = validate_dict_with_zip_context({"bucket_name": "b", "object_name": "o", "upload_name": "r.zip"})
    assert ctx.upload_name == "r.zip"
    assert validate_dict_with_zip_context({"bucket_name": "b", "object_name": "o"}).upload_name is None
