"""The "Analyze AI BOM file" path: the uploaded CycloneDX AI BOM is the inventory.

QA staging round 3 (Q3-02): the uploaded JSON went to an LLM map-reduce whose findings
became the scan's results. It invented a model the file does not hold ("Unpinned
Hugging Face model reference Llama-2-13B") with code EVIDENCE no repository has, and
its counts disagreed with the file (card Models 1 / Unlicensed 0, PDF and CycloneDX 5 /
4); the scan stored no SPDX or SARIF, so both downloads answered 409.

Now the engine imports the file (``aibom.integrations.bom_import``): the results, the
scores, the compliance checks and the CycloneDX / SPDX / SARIF documents come from the
uploaded BOM alone, so every count is the file's. An optional LLM review may add
advisories, and only grounded ones: each must name a component the file holds (its
bom-ref or its name); its location is the component's own recorded source and it
carries no code snippet. Anything else is dropped and counted.

Imports nothing heavy at module level (no LangChain): the LLM review is a callable the
agent passes in, so tests run it with a stub.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

#: above this many components and services the LLM review is not run (its cost grows
#: with the file; review 6184914027 of #549, M3); the import itself still runs
LLM_REVIEW_MAX_NODES = 500

#: what the LLM review may cite: one component or service of the uploaded BOM
GROUNDED_BASIS = "component of the uploaded AI BOM"
NOT_CYCLONEDX = (
    "The uploaded file is not a CycloneDX JSON AI BOM. Upload the CycloneDX (JSON) AI BOM; "
    "findings are read from the file's components, so another format cannot be analysed."
)


def _bom_index(bom: dict[str, Any]) -> tuple[dict[str, dict], dict[str, str]]:
    """bom-ref -> node, and lower-cased name / bom-ref -> bom-ref, over components and services."""
    by_ref: dict[str, dict] = {}
    by_name: dict[str, str] = {}
    for node in [*(bom.get("components") or []), *(bom.get("services") or [])]:
        if not isinstance(node, dict):
            continue
        ref = str(node.get("bom-ref") or "")
        if not ref:
            continue
        by_ref[ref] = node
        by_name.setdefault(ref.lower(), ref)
        name = str(node.get("name") or "").strip().lower()
        if name:
            by_name.setdefault(name, ref)
    return by_ref, by_name


def _as_dict(finding: Any) -> dict[str, Any]:
    if isinstance(finding, dict):
        return dict(finding)
    dump = getattr(finding, "model_dump", None)
    if callable(dump):
        try:
            return dict(dump(mode="json"))
        except TypeError:
            return dict(dump())
    return dict(getattr(finding, "__dict__", {}) or {})


def _source_of(node: dict[str, Any]) -> str:
    for p in node.get("properties") or []:
        if isinstance(p, dict) and p.get("name") == "discovery:source":
            return str(p.get("value") or "")
    return ""


def ground_llm_findings(findings: list[Any], bom: dict[str, Any]) -> tuple[list[dict[str, Any]], int]:
    """Keep the LLM findings that cite a component of ``bom`` (``bom_ref``, else the component name equal to a
    component's name or bom-ref); return ``(grounded advisories, number dropped)``.

    A grounded advisory keeps the LLM's title, description, fix and risk category, takes its location from the
    component's own ``discovery:source`` and carries no snippet: the file holds no code, so no code evidence can be
    true."""
    by_ref, by_name = _bom_index(bom)
    grounded: list[dict[str, Any]] = []
    dropped = 0
    for raw in findings or []:
        f = _as_dict(raw)
        ref = str(f.get("bom_ref") or "")
        if ref not in by_ref:
            ref = by_name.get(str(f.get("component_name") or "").strip().lower(), "")
        if not ref:
            dropped += 1
            continue
        node = by_ref[ref]
        grounded.append({
            "bom_ref": ref,
            "component_name": str(node.get("name") or ref),
            "title": str(f.get("title") or ""),
            "description": str(f.get("description") or ""),
            "suggested_fix": str(f.get("suggested_fix") or ""),
            "risk_category": str(f.get("risk_category") or ""),
            "location": _source_of(node),
            "snippet": "",
            "evidence_basis": f"{GROUNDED_BASIS}: {ref}",
            "source": "llm_review",
        })
    return grounded, dropped


def is_cyclonedx(doc: Any) -> bool:
    return isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX"


NOT_JSON = (
    "The uploaded file is not valid JSON. Upload the CycloneDX (JSON) AI BOM."
)


def check_upload(path: str) -> dict[str, Any]:
    """Read an uploaded AI BOM and refuse it, with the reason, when the import would: not JSON, not CycloneDX, or
    above the import caps (``ValueError``). The estimate calls this before any credit is charged (QA staging round 4,
    q3 N6: an oversized BOM was refused only after Start, 0.01 credit charged); the import calls it again."""
    from aibom.integrations.bom_import import check_size

    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            doc = json.load(fh)
    except ValueError:
        raise ValueError(NOT_JSON) from None
    if not is_cyclonedx(doc):
        raise ValueError(NOT_CYCLONEDX)
    check_size(doc)  # an oversized BOM is refused at once, with the limits
    return doc


def import_ai_bom_file(
    path: str,
    llm_review: Callable[[dict[str, Any]], list[Any]] | None = None,
    document_id: str | None = None,
) -> dict[str, Any]:
    """The worker's run-object for an uploaded AI BOM: the engine's import of the file, plus the grounded LLM
    advisories attached to the rows they cite (``advisories``) and ``ai_bom_llm_review`` saying how many were kept
    and dropped. The rows, counts and documents never depend on the LLM."""
    from aibom.integrations.bom_import import bom_size, import_to_devsecshield

    doc = check_upload(path)
    out = import_to_devsecshield(doc, document_id=document_id)
    review: list[Any] = []
    status = "not_run"
    nodes, _refs = bom_size(doc)
    if llm_review is not None and nodes > LLM_REVIEW_MAX_NODES:
        status = f"skipped: more than {LLM_REVIEW_MAX_NODES} components"
    elif llm_review is not None:
        try:
            review = list(llm_review(doc) or [])
            status = "done"
        except Exception as exc:  # noqa: BLE001 - an advisory review never fails the import
            status = f"failed: {type(exc).__name__}"
    advisories, dropped = ground_llm_findings(review, doc)
    rows = {r.get("bom_ref"): r for r in out.get("results") or [] if isinstance(r, dict)}
    attached = 0
    for adv in advisories:
        row = rows.get(adv["bom_ref"])
        if row is None:  # a component the inventory does not list (a catalog mention): nothing to attach to
            dropped += 1
            continue
        row.setdefault("advisories", []).append(adv)
        attached += 1
    out["ai_bom_llm_review"] = {
        "status": status,
        "grounded": attached,
        "dropped_ungrounded": dropped,
        "basis": f"an advisory is kept only when it names a {GROUNDED_BASIS}",
    }
    return out


__all__ = ["GROUNDED_BASIS", "LLM_REVIEW_MAX_NODES", "NOT_CYCLONEDX", "NOT_JSON", "check_upload", "ground_llm_findings", "import_ai_bom_file", "is_cyclonedx"]
