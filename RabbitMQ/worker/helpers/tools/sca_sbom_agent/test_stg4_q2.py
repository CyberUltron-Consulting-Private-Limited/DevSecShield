"""Staging QA round 4, lane q2 (D4): the SBOM worker's fixes, on the reviewer's uploaded SBOMs.

* B2: a CycloneDX supplier is an object; its name goes on the inventory row, never ``str()`` of the dict.
* B3: the uploaded purls keep their qualifiers (arch, upstream, distro) in the worker's document.
* m4-10: the Go standard library caveat only when the inventory has Go modules.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_WORKER = Path(__file__).resolve().parents[3]
if str(_WORKER) not in sys.path:
    sys.path.insert(0, str(_WORKER))

FIXTURES = Path(__file__).parent / "fixtures"


def _assembled(name: str) -> dict:
    from helpers.tools.sca_sbom_agent.merge_inventory import assemble_cyclonedx, merge_cdx_components

    src = json.loads((FIXTURES / name).read_text())
    return src, assemble_cyclonedx(merge_cdx_components(src), tools=["uploaded-sbom"],
                                   subject=src["metadata"]["component"], subject_name="uploaded-sbom",
                                   source_docs=[src])


@pytest.mark.parametrize(("name", "supplier"), [("qa4-q2-debian12.cdx.json", "debian"),
                                                 ("qa4-q2-alpine319.cdx.json", "alpine")])
def test_b2_supplier_object_gives_its_name(name: str, supplier: str) -> None:
    from helpers.tools.sca_sbom_agent.merge_inventory import inventory_to_finding_rows, party_name

    _, bom = _assembled(name)
    rows = [r for r in inventory_to_finding_rows(bom["components"]) if r.get("purl")]  # the OS entry names none
    assert len(rows) >= 4 and all(r.get("supplier") == supplier for r in rows), [r.get("supplier") for r in rows]
    assert party_name({"name": " Acme "}) == "Acme" and party_name("Acme") == "Acme" and party_name(None) == ""


@pytest.mark.parametrize("name", ["qa4-q2-debian12.cdx.json", "qa4-q2-alpine319.cdx.json"])
def test_b3_uploaded_purl_qualifiers_are_kept(name: str) -> None:
    from helpers.tools.sca_sbom_agent.merge_inventory import inventory_to_finding_rows

    src, bom = _assembled(name)
    uploaded = sorted(c["purl"] for c in src["components"] if c.get("purl"))
    assert sorted(c["purl"] for c in bom["components"] if c.get("purl")) == uploaded
    assert sorted(r["purl"] for r in inventory_to_finding_rows(bom["components"]) if r.get("purl")) == uploaded


def test_m4_10_go_note_only_with_go_modules() -> None:
    from helpers.tools.sca_sbom_agent.main import GO_STDLIB_NOTE, coverage_note

    python_only = [{"purl": "pkg:pypi/flask@2.0"}]
    with_go = python_only + [{"purl": "pkg:golang/github.com/gin-gonic/gin@v1.9.1"}]
    assert coverage_note(python_only) == ""
    assert coverage_note(python_only, "1 of 1 components have no hash") == "1 of 1 components have no hash"
    assert coverage_note(with_go) == GO_STDLIB_NOTE
    assert coverage_note(with_go, "x") == f"{GO_STDLIB_NOTE}. x"
