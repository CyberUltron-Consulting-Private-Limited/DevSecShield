"""Review 6184914027 of #549: M3 (an uploaded AI BOM is bounded and imports in linear
time) and m4 (every stamped BOM document has its own serialNumber)."""

from __future__ import annotations

import copy
import time

import pytest

from aibom.emit.cyclonedx import emit_cyclonedx
from aibom.emit.validate import (
    CDX_ITEMWISE_FROM,
    SPDX_ELEMENTWISE_FROM,
    validate_cyclonedx,
    validate_spdx,
)
from aibom.integrations.bom_import import (
    MAX_IMPORT_MODELS,
    MAX_IMPORT_NODES,
    BomTooLarge,
    import_to_devsecshield,
)


def _libraries(n: int) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "library",
                "bom-ref": f"lib-{i}",
                "name": f"pkg{i}",
                "licenses": [{"license": {"id": "MIT"}}],
            }
            for i in range(n)
        ],
    }


def test_eight_thousand_components_import_well_under_thirty_seconds() -> None:
    start = time.monotonic()
    out = import_to_devsecshield(_libraries(8000))
    elapsed = time.monotonic() - start
    assert elapsed < 30, elapsed
    assert len(out["results"]) == 8000
    assert len(out["ai_bom_json"]["components"]) == 8000


def test_above_the_caps_is_refused_at_once() -> None:
    for doc in (
        _libraries(MAX_IMPORT_NODES + 1),
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {"type": "machine-learning-model", "bom-ref": f"m-{i}", "name": f"m{i}"}
                for i in range(MAX_IMPORT_MODELS + 1)
            ],
        },
    ):
        start = time.monotonic()
        with pytest.raises(BomTooLarge) as err:
            import_to_devsecshield(doc)
        assert time.monotonic() - start < 2
        assert "too large to import" in str(err.value)


def test_itemwise_validation_keeps_the_schemas_rules() -> None:
    """The large-document paths still reject what the one-pass check rejects."""
    out = import_to_devsecshield(_libraries(max(CDX_ITEMWISE_FROM, 400)))
    bom, spdx = out["ai_bom_json"], out["ai_bom_spdx"]
    assert len(spdx["@graph"]) >= SPDX_ELEMENTWISE_FROM
    assert validate_cyclonedx(bom) == [] and validate_spdx(spdx) == []
    bad = copy.deepcopy(bom)
    bad["components"][7]["type"] = "not-a-type"
    assert any(e.startswith("components/7") for e in validate_cyclonedx(bad))
    dup = copy.deepcopy(bom)
    dup["components"][9] = copy.deepcopy(dup["components"][3])
    assert any("non-unique" in e for e in validate_cyclonedx(dup))
    bad_spdx = copy.deepcopy(spdx)
    target = next(
        i
        for i, e in enumerate(bad_spdx["@graph"])
        if e.get("type") == "software_Package"
    )
    bad_spdx["@graph"][target]["unknownProperty"] = 1
    assert any(e.startswith(f"@graph/{target}") for e in validate_spdx(bad_spdx))


def test_two_scans_in_one_second_have_two_serials() -> None:
    """Same inventory, same second, two scan runs: two serials; one scan rendered
    twice keeps its serial (the determinism contract); no run id and no time (the
    goldens): the content-only serial."""
    from aibom.integrations.bom_import import result_from_cyclonedx

    result = result_from_cyclonedx(_libraries(3))
    result.generated_at = "2026-12-03T08:50:21Z"
    result.document_id = "task-1"
    first = emit_cyclonedx(result)["serialNumber"]
    assert emit_cyclonedx(result)["serialNumber"] == first
    result.document_id = "task-2"
    second = emit_cyclonedx(result)["serialNumber"]
    assert first != second
    a = import_to_devsecshield(_libraries(3), document_id="task-a")
    b = import_to_devsecshield(_libraries(3), document_id="task-b")
    assert a["ai_bom_json"]["serialNumber"] != b["ai_bom_json"]["serialNumber"]
    result.generated_at = result.document_id = None
    assert (
        emit_cyclonedx(result)["serialNumber"] == emit_cyclonedx(result)["serialNumber"]
    )
