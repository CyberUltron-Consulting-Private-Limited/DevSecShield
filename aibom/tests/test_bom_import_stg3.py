"""An uploaded CycloneDX AI BOM imports to the same inventory, counts and grade as the
scan that produced it (QA stg3 Q3-02: the file path counted Models 1 / Unlicensed 0
against the file's 5 / 4, and stored no SPDX or SARIF)."""

from __future__ import annotations

from pathlib import Path

import pytest

from aibom.integrations.bom_import import (
    SOURCE_PROPERTY,
    NotACycloneDxBom,
    import_to_devsecshield,
)
from aibom.integrations.devsecshield import scan_to_devsecshield


def _repo(root: Path) -> Path:
    for layer in ("layer_0", "layer_1"):
        d = root / "out" / layer
        d.mkdir(parents=True)
        (d / "weights_up.bin").write_bytes(layer.encode() * 64)
    (root / "app.py").write_text(
        "from openai import OpenAI\nc = OpenAI()\n"
        'c.chat.completions.create(model="gpt-4o", messages=[])\n'
    )
    (root / "requirements.txt").write_text("openai==1.40.0\n")
    return root


def _models(out: dict) -> list[str]:
    return sorted(
        c["bom-ref"]
        for c in out["ai_bom_json"]["components"]
        if c["type"] == "machine-learning-model"
    )


def test_import_round_trips_the_scan(tmp_path: Path) -> None:
    scanned = scan_to_devsecshield(str(_repo(tmp_path)), level=4)
    imported = import_to_devsecshield(scanned["ai_bom_json"])
    assert _models(imported) == _models(scanned)
    assert sorted(r["bom_ref"] for r in imported["results"]) == sorted(
        r["bom_ref"] for r in scanned["results"]
    )
    for key in ("risk_normalized", "risk_grade", "severity_counts"):
        assert imported["ai_bom_scores"][key] == scanned["ai_bom_scores"][key], key
    lic = {r["bom_ref"]: r["license"] for r in scanned["results"]}
    assert {r["bom_ref"]: r["license"] for r in imported["results"]} == lic
    assert imported["ai_bom_spdx"]["@graph"] and imported["ai_bom_sarif"]["runs"]
    meta = imported["ai_bom_json"]["metadata"]
    props = {p["name"]: p["value"] for p in meta["properties"]}
    assert props[SOURCE_PROPERTY] == "uploaded CycloneDX AI BOM"


def test_rows_carry_no_code_the_file_does_not_hold(tmp_path: Path) -> None:
    scanned = scan_to_devsecshield(str(_repo(tmp_path)), level=4)
    bom = scanned["ai_bom_json"]
    imported = import_to_devsecshield(bom)
    text = str(bom)
    for row in imported["results"]:
        assert not row.get("snippet") or row["snippet"] in text


def test_not_cyclonedx_is_refused() -> None:
    with pytest.raises(NotACycloneDxBom):
        import_to_devsecshield({"spdxVersion": "SPDX-2.3"})
