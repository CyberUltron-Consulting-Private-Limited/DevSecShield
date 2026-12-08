"""Import an uploaded CycloneDX AI BOM into a scored :class:`ScanResult`.

The "Analyze AI BOM file" path (QA stg3 Q3-02) used to hand the uploaded JSON to an
LLM, whose findings invented code evidence ("Unpinned Hugging Face model Llama-2-13B"
with a snippet the repository never had) and whose counts disagreed with the file
(card Models 1 / Unlicensed 0 against 5 / 4 in the BOM). Here the file IS the
inventory: every component, licence, hash and dependency is read from it, the flags
follow the scanners' rules on the graph alone (no file is read, so none of them
cites code), and the result goes through the same scorer, compliance checks and
emitters as a repository scan. So the results card, the PDF, CycloneDX, SPDX and
SARIF count the same models and unlicensed components, and SPDX / SARIF exist for an
imported BOM.

Lanes (``aibom/contract/lanes``): this builds components, edges and flags; scoring
and checks stay in ``score/`` and ``compliance/``.
"""

from __future__ import annotations

import json
import tempfile
import time
from pathlib import Path
from typing import Any

from aibom import compliance as _compliance
from aibom.emit.cyclonedx import GENERATED_PROPERTY
from aibom.emit.identity import TOOL_NAMES, utc_now
from aibom.integrations.devsecshield import normalize
from aibom.model.component import (
    Considerations,
    DatasetComponent,
    FrameworkComponent,
    Hash,
    InfraComponent,
    MetadataComponent,
    ModelCard,
    ModelComponent,
    ModelFileComponent,
    SecretComponent,
    ServiceComponent,
    ToolComponent,
    is_deidentified,
)
from aibom.model.result import (
    REL_DEPENDS_ON,
    REL_SERVED_BY,
    REL_TRAINED_ON,
    ScanResult,
)
from aibom.scan.registry import ScanContext
from aibom.scan.scanners.model_file_scan import WeightFileLicence
from aibom.scan.scanners.secret_scan import SECRET_KINDS
from aibom.score.scorer import score_result

#: metadata property naming where the inventory came from (an uploaded file)
SOURCE_PROPERTY = "aibom:inventory_source"
SOURCE_UPLOADED = "uploaded CycloneDX AI BOM"


#: the largest uploaded AI BOM imported (components + services); a larger one is refused
#: at once, before any work (review 6184914027 of #549, M3: 20,000 components held a
#: worker for the 15-minute task limit and then failed)
MAX_IMPORT_NODES = 10_000
#: the most dependency references read
MAX_IMPORT_DEPENDENCY_REFS = 50_000
#: the most machine-learning-model components (models and weight files): each is a full
#: AI package in the SPDX document, the costliest element to emit and validate
MAX_IMPORT_MODELS = 1_000


class NotACycloneDxBom(ValueError):
    """The uploaded file is not a CycloneDX JSON BOM."""


class BomTooLarge(NotACycloneDxBom):
    """The uploaded BOM holds more components than an import takes."""


def bom_models(doc: Any) -> int:
    comps = doc.get("components") if isinstance(doc, dict) else None
    return sum(
        1 for c in comps or [] if isinstance(c, dict)
        and c.get("type") == "machine-learning-model"
    ) if isinstance(comps, list) else 0


def bom_size(doc: Any) -> tuple[int, int]:
    """(components + services, dependency references) of a CycloneDX document."""
    if not isinstance(doc, dict):
        return 0, 0
    nodes = sum(
        len(doc.get(k) or []) for k in ("components", "services")
        if isinstance(doc.get(k), list)
    )
    deps = doc.get("dependencies") if isinstance(doc.get("dependencies"), list) else []
    refs = sum(
        1 + len(d.get("dependsOn") or []) for d in deps if isinstance(d, dict)
    )
    return nodes, refs


def check_size(doc: Any) -> None:
    """Refuse a BOM above the import caps with the reason, before any work."""
    nodes, refs = bom_size(doc)
    ml = bom_models(doc)
    if nodes > MAX_IMPORT_NODES or refs > MAX_IMPORT_DEPENDENCY_REFS or (
        ml > MAX_IMPORT_MODELS
    ):
        raise BomTooLarge(
            f"The uploaded AI BOM is too large to import: {nodes:,} components and "
            f"services ({ml:,} models and weight files), {refs:,} dependency "
            f"references. The limits are {MAX_IMPORT_NODES:,} components and "
            f"services, {MAX_IMPORT_MODELS:,} models and weight files and "
            f"{MAX_IMPORT_DEPENDENCY_REFS:,} dependency references. Split the file, "
            "or scan the repository instead."
        )


def _props(node: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in node.get("properties") or []:
        if isinstance(p, dict) and p.get("name") is not None:
            name = str(p["name"])
            if name in ("dss:compliance", GENERATED_PROPERTY):
                # the platform's per-row control map; the generated-parts mark
                # (read by _model_card, written back by the emitter)
                continue
            out.setdefault(name, str(p.get("value", "")))
    return out


def _hashes(node: dict[str, Any]) -> list[Hash] | None:
    out = [
        Hash(alg=str(h["alg"]), content=str(h["content"]))
        for h in node.get("hashes") or []
        if isinstance(h, dict) and h.get("alg") and h.get("content")
    ]
    return out or None


def _licenses(node: dict[str, Any]) -> list[dict] | None:
    out = [x for x in node.get("licenses") or [] if isinstance(x, dict)]
    return out or None


def _generated(node: dict[str, Any], ours: bool) -> set[str]:
    """The parts of a model's entry the platform generated (QA stg4 q3 N2): the
    ``aibom:generated`` property our emitter writes; in a BOM our tool emitted before
    that property existed, the considerations of a model referenced in code
    (``modelref-``), the only ones it ever derived. A third-party BOM states none."""
    out: set[str] = set()
    for p in node.get("properties") or []:
        if isinstance(p, dict) and p.get("name") == GENERATED_PROPERTY:
            out.update(x.strip() for x in str(p.get("value") or "").split(","))
    if ours and str(node.get("bom-ref") or "").startswith("modelref-"):
        out.add(_CONSIDERATIONS)
    out.discard("")
    return out


_CONSIDERATIONS = "modelCard.considerations"
_OUT_OF_SCOPE = "Out of scope: "


def _derived_considerations(cons: dict[str, Any]) -> Considerations:
    """Generated considerations, kept as generated: shown and re-emitted, never
    documented intended use, users or limitations for a check."""
    limits = [str(t) for t in cons.get("technicalLimitations") or []]
    return Considerations(
        use_cases=[str(u) for u in cons.get("useCases") or []],
        technical_limitations=[t for t in limits if not t.startswith(_OUT_OF_SCOPE)],
        out_of_scope=[
            t[len(_OUT_OF_SCOPE):] for t in limits if t.startswith(_OUT_OF_SCOPE)
        ],
        derived=True,
    )


def _model_card(node: dict[str, Any], ours: bool = False) -> ModelCard:
    card = node.get("modelCard") if isinstance(node.get("modelCard"), dict) else {}
    params = card.get("modelParameters") or {}
    cons = card.get("considerations") or {}
    approach = params.get("approach") or {}
    generated = _CONSIDERATIONS in _generated(node, ours) and isinstance(cons, dict)
    # a third-party BOM's use cases are its author's statement of intended use; the
    # platform's own generated text is not (an export re-imported passed EUAIACT-1)
    uses = [] if generated else (cons.get("useCases") or [])
    return ModelCard(
        approach_type=approach.get("type") if isinstance(approach, dict) else None,
        task=params.get("task"),
        architecture_family=params.get("architectureFamily"),
        model_architecture=params.get("modelArchitecture"),
        datasets=[
            str(d.get("ref"))
            for d in params.get("datasets") or []
            if isinstance(d, dict) and d.get("ref")
        ],
        intended_use="; ".join(str(u) for u in uses) or None,
        considerations=_derived_considerations(cons) if generated and cons else None,
    )


def _common(node: dict[str, Any]) -> dict[str, Any]:
    publisher = node.get("publisher") or (node.get("supplier") or {}).get("name")
    if not publisher and isinstance(node.get("provider"), dict):
        publisher = node["provider"].get("name")
    return {
        "bom_ref": str(node.get("bom-ref") or node.get("name")),
        "name": str(node.get("name") or node.get("bom-ref")),
        "version": node.get("version"),
        "publisher": publisher,
        "licenses": _licenses(node),
        "hashes": _hashes(node),
        "purl": node.get("purl"),
        "properties": _props(node) or None,
    }


def _component(node: dict[str, Any], ours: bool = False) -> Any:
    kind = str(node.get("type") or "")
    common = _common(node)
    props = common["properties"] or {}
    if kind == "machine-learning-model":
        if props.get("model:weight_file") == "true":
            return ModelFileComponent(**common)
        return ModelComponent(**common, model_card=_model_card(node, ours))
    if kind in ("library", "framework"):
        return FrameworkComponent(**common)
    if kind == "data":
        if "secret:kind" in props:
            kind_ = props["secret:kind"]
            label, provider = SECRET_KINDS.get(kind_, (common["name"], None))
            if common["name"] == kind_:  # a BOM emitted before the readable names
                common["name"] = label
            if provider and "secret:provider" not in props:
                common["properties"] = {**props, "secret:provider": provider}
            return SecretComponent(**common)
        return DatasetComponent(**common)
    if kind in ("platform", "container", "device", "operating-system"):
        return InfraComponent(**common)
    return ToolComponent(**common)


def _service(node: dict[str, Any]) -> ServiceComponent:
    common = _common(node)
    props = dict(common["properties"] or {})
    endpoints = node.get("endpoints") or []
    if endpoints and "service:endpoint" not in props:
        props["service:endpoint"] = str(endpoints[0])
    if node.get("trustZone") and "service:trust_zone" not in props:
        props["service:trust_zone"] = str(node["trustZone"])
    props.pop("aibom:service_kind", None)
    common["properties"] = props or None
    common.pop("hashes")
    common.pop("purl")
    return ServiceComponent(**common)


_MENTION = "aibom:modelMention"


def _mentions(meta: dict[str, Any]) -> list[ModelComponent]:
    out: list[ModelComponent] = []
    for i, p in enumerate(meta.get("properties") or []):
        if not isinstance(p, dict) or p.get("name") != _MENTION:
            continue
        try:
            m = json.loads(str(p.get("value")))
        except ValueError:
            continue
        if not isinstance(m, dict) or not m.get("name"):
            continue
        kind = str(m.get("reference_type") or "catalog")
        kind = kind if kind in ("catalog", "test") else "catalog"
        out.append(
            ModelComponent(
                bom_ref=f"modelmention-{i}",
                name=str(m["name"]),
                properties={
                    "model:reference_type": kind,
                    "discovery:source": str(m.get("location") or ""),
                },
            )
        )
    return out


def _graph_flags(ctx: ScanContext) -> None:
    """The scanners' rules that read the graph alone (never a file)."""
    for comp in ctx.components:
        props = comp.properties or {}
        if comp.kind == "model" and props.get("model:reference_type") not in (
            "catalog",
            "test",
        ):
            if not comp.licenses:
                ctx.add_flag(
                    "MODEL_LICENSE_UNKNOWN",
                    comp.bom_ref,
                    severity="note",
                    message=(
                        f"Model {comp.name!r} declares no licence in the uploaded AI "
                        "BOM; classify its licence manually."
                    ),
                )
        elif comp.kind == "framework" and not comp.licenses:
            ctx.add_flag(
                "FRAMEWORK_LICENSE_UNKNOWN",
                comp.bom_ref,
                severity="note",
                message=(
                    f"Library {comp.name!r} declares no licence in the uploaded AI BOM."
                ),
            )
        elif comp.kind == "secret":
            ctx.add_flag(
                "HARDCODED_SECRET",
                comp.bom_ref,
                severity="error",
                message=(
                    f"The uploaded AI BOM records a hardcoded {comp.name} "
                    f"({props.get('secret:masked', 'masked')}) at "
                    f"{props.get('discovery:source', 'an unstated location')}; "
                    "rotate or revoke it, remove it from the git history and load "
                    "it from a secret manager."
                ),
            )
        elif comp.kind == "dataset" and not is_deidentified(comp):
            ctx.add_flag(
                "DATASET_NO_DEIDENT",
                comp.bom_ref,
                severity="error",
                message=(
                    f"Dataset {comp.name!r} has no evidence of de-identification in "
                    "the uploaded AI BOM."
                ),
            )


def _new_node(seen: set[str], node: Any) -> bool:
    """A component / service node with an identity the inventory does not hold yet (a
    set of seen refs: ``ScanContext.has_ref`` is a list scan, quadratic over a BOM)."""
    if not isinstance(node, dict):
        return False
    ref = node.get("bom-ref") or node.get("name")
    if not ref or str(ref) in seen:
        return False
    seen.add(str(ref))
    return True


def _emitted_by_us(doc: dict[str, Any]) -> bool:
    """The BOM names this platform's AI BOM tool in ``metadata.tools``."""
    raw = doc.get("metadata")
    meta: dict[str, Any] = raw if isinstance(raw, dict) else {}
    tools = meta.get("tools")
    comps = tools.get("components") if isinstance(tools, dict) else tools
    return any(
        isinstance(t, dict) and t.get("name") == TOOL_NAMES["aibom"]
        for t in comps or []
    ) if isinstance(comps, list) else False


def result_from_cyclonedx(doc: Any) -> ScanResult:
    """Build a scored ScanResult from a CycloneDX JSON BOM (components, services,
    dependencies, metadata properties). Raises :class:`NotACycloneDxBom`."""
    if not isinstance(doc, dict) or doc.get("bomFormat") != "CycloneDX":
        raise NotACycloneDxBom("the uploaded file is not a CycloneDX JSON BOM")
    check_size(doc)
    with tempfile.TemporaryDirectory() as empty:
        ctx = ScanContext(Path(empty))  # no file is read: the graph rules only
        seen: set[str] = set()
        ours = _emitted_by_us(doc)
        for node in doc.get("components") or []:
            if _new_node(seen, node):
                ctx.add_component(_component(node, ours))
        for node in doc.get("services") or []:
            if _new_node(seen, node):
                ctx.add_component(_service(node))
        kinds = {c.bom_ref: c.kind for c in ctx.components}
        for dep in doc.get("dependencies") or []:
            src = str((dep or {}).get("ref") or "")
            if src not in kinds:
                continue
            for dst in dep.get("dependsOn") or []:
                dst = str(dst)
                if dst not in kinds or dst == src:
                    continue
                rel = REL_DEPENDS_ON
                if kinds[src] == "model" and kinds[dst] == "service":
                    rel = REL_SERVED_BY
                elif kinds[src] == "model" and kinds[dst] == "dataset":
                    rel = REL_TRAINED_ON
                ctx.add_edge(src, rel, dst)
        _graph_flags(ctx)
        WeightFileLicence().scan(ctx)
    meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    properties = _props(meta)
    # a model only named in a catalog / document / test: one repeated property each,
    # kept as a mention (listed, never counted), as the engine records it
    mentions = _mentions(meta)
    properties.pop(_MENTION, None)
    properties.pop("regulatory:disclaimer", None)  # the emitter writes its own
    properties[SOURCE_PROPERTY] = SOURCE_UPLOADED
    subject_node = meta.get("component")
    if not isinstance(subject_node, dict):
        subject_node = {}
    result = ScanResult(
        subject=MetadataComponent(
            name=str(subject_node.get("name") or "uploaded AI BOM"),
            version=subject_node.get("version"),
        ),
        components=sorted(
            [*ctx.components, *mentions], key=lambda c: (c.kind, c.bom_ref)
        ),
        edges=ctx.edges,
        flags=ctx.flags,
        properties=properties,
    )
    result.sort()
    score_result(result)
    from aibom.owasp import annotate as annotate_owasp

    annotate_owasp(result)
    return result


def import_to_devsecshield(
    source: str | Path | dict[str, Any],
    *,
    attestations: dict[str, dict[str, str]] | None = None,
    document_id: str | None = None,
) -> dict[str, Any]:
    """The worker's entry for an uploaded AI BOM file: the same locked run-object a
    repository scan returns (results, CycloneDX, SPDX, SARIF, compliance, scores)."""
    start = time.monotonic()
    if isinstance(source, dict):
        doc = source
    else:
        with open(source, encoding="utf-8", errors="replace") as fh:
            doc = json.load(fh)
    result = result_from_cyclonedx(doc)
    result.generated_at = utc_now()
    result.document_id = document_id  # the host's scan-run id: one serial per scan
    _compliance.run_all(result, evidence=attestations or {})
    return normalize(result, duration_of_scan=time.monotonic() - start)


__all__ = [
    "MAX_IMPORT_DEPENDENCY_REFS",
    "MAX_IMPORT_MODELS",
    "MAX_IMPORT_NODES",
    "BomTooLarge",
    "NotACycloneDxBom",
    "bom_models",
    "bom_size",
    "check_size",
    "SOURCE_PROPERTY",
    "import_to_devsecshield",
    "result_from_cyclonedx",
]
