"""Scanner: a model repo's ``config.json`` + ``MODEL_CARD.md`` + dataset card +
weight file -> a model component, its dataset(s), the edges between them, and
semantic flags.

Runs after the requirements scanner so it can link ``depends_on`` edges to the
frameworks already in the context. Produces:

* the ``model`` component (modelParameters from config.json; identity / metrics /
  considerations / clinical+regulatory from the model card; weight-file hash),
* the ``dataset`` component(s) from dataset cards,
* edges: ``trained_on`` / ``depends_on`` / ``served_by`` / ``deployed_at``,
* flags: ``MODEL_NO_LICENSE``, ``MODEL_EU_AI_ACT_HIGH_RISK``,
  ``MODEL_PHI_AT_INFERENCE``, ``DATASET_NO_DEIDENT``,
  ``DATASET_DECLARED_NOT_FOUND``, ``SERVICE_REF_COLLISION``,
  ``SITE_REF_COLLISION``.

It also sets the BOM subject (the deployed SaMD application) and BOM-level
promoted properties. It does NOT compute scores.
"""

from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

import yaml

from aibom.model.component import (
    InfraComponent,
    MetadataComponent,
    ModelCard,
    ModelComponent,
    ServiceComponent,
    is_deidentified,
)
from aibom.model.result import (
    REL_DEPENDS_ON,
    REL_DEPLOYED_AT,
    REL_SERVED_BY,
    REL_TRAINED_ON,
)
from aibom.scan.parsers.config_json import parse_config
from aibom.scan.parsers.dataset_card import parse_dataset_card
from aibom.scan.parsers.frontmatter import split_frontmatter
from aibom.scan.parsers.model_card import (
    ParsedModelCard,
    parse_model_card,
    readme_is_model_card,
    ref_slug,
)
from aibom.scan.parsers.model_file import (
    MODEL_FILE_SUFFIXES,
    find_model_files,
    model_file_ref,
    sha256_hash,
)
from aibom.scan.registry import ScanContext, Scanner, register
from aibom.scan.safe_files import is_regular_file, read_text

_MODEL_CARD_NAMES = {"model_card.md", "modelcard.md"}


def _markdown_files(root: Path) -> list[Path]:
    """Sorted .md files under ``root`` (case-insensitive extension match).

    ``Path.glob('*.md')`` is case-SENSITIVE even on case-insensitive volumes, so
    a ``MODEL_CARD.MD`` would be silently skipped; iterate + compare suffixes.
    """
    return sorted(
        p for p in root.iterdir() if p.suffix.lower() == ".md" and is_regular_file(p)
    )


def _find_model_card(root: Path) -> Path | None:
    """The folder's model card: ``MODEL_CARD.md`` / ``modelcard.md``, else a
    Hugging Face style ``README.md`` whose front matter is model-card metadata
    (``scan/parsers/model_card.readme_is_model_card``: a model-specific key, or
    ``license`` / ``name`` beside weights in this folder; never a Space or dataset
    card; review 6235087631 of #556, M1). Any other README is the project's."""
    files = _markdown_files(root)
    for p in files:
        if p.name.lower() in _MODEL_CARD_NAMES:
            return p
    for p in files:
        if p.name.lower() == "readme.md" and _readme_card(p):
            return p
    return None


def _readme_card(path: Path) -> bool:
    text = read_text(path)
    if not text:
        return False
    try:
        fm, _body = split_frontmatter(text)
    except yaml.YAMLError:
        return False
    if not fm:
        return False
    home = path.parent
    # weights directly in the README's own folder (not below it)
    has_weights = any(
        p.suffix.lower() in MODEL_FILE_SUFFIXES and is_regular_file(p)
        for p in home.iterdir()
    )
    return readme_is_model_card(fm, has_weights)


def _model_homes(root: Path) -> list[Path]:
    """The folders that can hold a model's card: the repository root and every
    folder holding a weight file (a weight-variant folder's parent: ``onnx/``,
    ``openvino/`` …). Sorted, root first."""
    homes: set[Path] = set()
    for wf in find_model_files(root):
        home = wf.parent
        if home != root and home.name.lower() in _VARIANT_DIRS:
            home = home.parent
        if home != root:
            homes.add(home)
    return [root, *sorted(homes)]


def _find_dataset_cards(root: Path) -> list[Path]:
    return [
        p
        for p in _markdown_files(root)
        if "dataset" in p.name.lower() and "card" in p.name.lower()
    ]


#: sub-folders a model repository keeps its own weight variants in (Hugging Face
#: ``onnx/model_quantized.onnx``, ``openvino/…``): weights there belong to the card
_VARIANT_DIRS = frozenset(
    {"onnx", "openvino", "quantized", "fp16", "int8", "int4", "gguf", "ggml", "weights"}
)
_OWN_MARKERS = ("readme.md", "model_card.md", "config.json")


def own_weight_files(root: Path, card_path: Path) -> list[Path]:
    """The weight files a model card describes (review 6184914027 of #549, M2): those in
    the card's own folder or its weight-variant sub-folders, and any other file the card
    or the folder's ``config.json`` names. A vendored weight elsewhere
    (``third_party/other-vendor-model/pytorch_model.bin``) is another maker's model:
    it never takes this card's licence or card."""
    home = card_path.parent
    named = ""
    for text_file in (card_path, home / "config.json"):
        if is_regular_file(text_file):
            with contextlib.suppress(OSError):
                named += text_file.read_text(encoding="utf-8", errors="replace")
    return [wf for wf in find_model_files(root) if _owned(wf, root, home, named)]


def _owned(wf: Path, root: Path, home: Path, named: str) -> bool:
    try:
        rel = wf.relative_to(home)
    except ValueError:
        rel = None
    in_variant_dir = (
        rel is not None
        and len(rel.parts) > 1
        and rel.parts[0].lower() in _VARIANT_DIRS
        and not any(
            is_regular_file(home.joinpath(*rel.parts[:i]) / m)
            for i in range(1, len(rel.parts))
            for m in _OWN_MARKERS
        )
    )
    return (
        (rel is not None and len(rel.parts) == 1)
        or in_variant_dir
        or wf.relative_to(root).as_posix() in named
    )


def _build_model(
    card: ParsedModelCard, config_params: dict, weights: list[Path]
) -> ModelComponent:
    model_card = ModelCard(
        approach_type=config_params.get("approach_type"),
        task=config_params.get("task"),
        architecture_family=config_params.get("architecture_family"),
        model_architecture=config_params.get("model_architecture"),
        datasets=list(card.datasets),
        inputs=list(config_params.get("inputs", [])),
        outputs=list(config_params.get("outputs", [])),
        performance_metrics=card.performance_metrics,
        considerations=card.considerations,
        pedigree_ancestors=card.pedigree_ancestors,
        intended_use=card.intended_use,
        modality=card.modality,
        body_part=card.body_part,
        pacs_ae_title=card.pacs_ae_title,
        fda_product_code=card.fda_product_code,
        device_class=card.device_class,
        eu_ai_act_risk_tier=card.eu_ai_act_risk_tier,
        uses_sensitive_personal_information=card.uses_sensitive_personal_information,
        human_oversight=card.human_oversight,
    )
    hashes = [sha256_hash(p) for p in weights] or None
    return ModelComponent(
        bom_ref=card.bom_ref,
        name=card.name,
        version=card.version,
        publisher=card.publisher,
        licenses=card.licenses,
        hashes=hashes,
        external_references=card.external_references or None,
        model_card=model_card,
    )


def _bom_properties(card: ParsedModelCard) -> dict[str, str]:
    props: dict[str, str] = {}
    if card.modality:
        props["clinical:modality"] = card.modality
    if card.fda_product_code:
        props["regulatory:fda_product_code"] = card.fda_product_code
    if card.device_class:
        props["regulatory:device_class"] = card.device_class
    if card.eu_ai_act_risk_tier:
        props["regulatory:eu_ai_act_risk"] = card.eu_ai_act_risk_tier
    return props


def _baa_value(raw: Any) -> str:
    """Normalize a BAA flag to the tri-state service:baa enum."""
    if raw is True:
        return "true"
    if raw is False:
        return "false"
    text = str(raw or "unknown").strip().lower()
    return text if text in {"true", "false", "unknown"} else "unknown"


def _service_node(spec: dict[str, Any]) -> ServiceComponent | None:
    """Build the inference-service node (carries service:baa) from a card spec."""
    name = str(spec.get("name") or "").strip()
    if not name:
        return None
    bom_ref = str(spec.get("bom_ref") or f"service-{name.lower().replace(' ', '-')}")
    return ServiceComponent(
        bom_ref=bom_ref,
        name=name,
        properties={"service:baa": _baa_value(spec.get("baa"))},
    )


def _site_node(spec: dict[str, Any]) -> InfraComponent | None:
    """Build a deployment-site node (version/last_validated/drift_status)."""
    name = str(spec.get("name") or "").strip()
    if not name:
        return None
    bom_ref = str(spec.get("bom_ref") or f"site-{name.lower().replace(' ', '-')}")
    props: dict[str, str] = {}
    for key in ("version", "last_validated", "drift_status"):
        val = spec.get(key)
        if val is not None and str(val).strip():
            props[f"site:{key}"] = str(val).strip()
    return InfraComponent(bom_ref=bom_ref, name=name, properties=props or None)


def _link_node(
    ctx: ScanContext,
    model_ref: str,
    node: ServiceComponent | InfraComponent | None,
    rel: str,
    collision_flag: str,
) -> None:
    """Add an inline-built node + its edge, guarding bom_ref uniqueness.

    Author-supplied service/site bom_refs are untrusted. A ref that collides
    with an existing component (e.g. the model itself, or a duplicate site)
    would make ``by_ref()``/``neighbors()`` resolve the edge to the WRONG node,
    silently corrupting the graph-only HIPAA / deployment checks. So, like the
    ``trained_on`` guard, we skip a colliding node and raise an advisory flag
    rather than emit two components sharing one bom_ref.
    """
    if node is None:
        return
    if ctx.has_ref(node.bom_ref):
        ctx.add_flag(
            collision_flag,
            model_ref,
            severity="warning",
            message=(
                f"{rel} bom_ref {node.bom_ref!r} collides with an existing "
                "component; skipped to keep bom_refs unique (a colliding ref "
                "would corrupt the graph lookups that compliance checks read)."
            ),
        )
        return
    ctx.add_component(node)
    ctx.add_edge(model_ref, rel, node.bom_ref)


@register
class ModelRepoScanner(Scanner):
    name = "model-repo"
    order = 20  # runs after framework producers so depends_on edges can resolve

    def matches(self, root: Path) -> bool:
        # a card can also sit in a folder that holds weights (q3 N3)
        card = _find_model_card(root)
        return (
            card is not None
            or is_regular_file(root / "config.json")
            or bool(find_model_files(root))
        )

    def scan(self, ctx: ScanContext) -> None:
        root = ctx.root

        # Datasets first, so the model can link trained_on edges to them.
        for dc_path in _find_dataset_cards(root):
            dataset = parse_dataset_card(dc_path)
            if dataset is None:
                continue
            ctx.add_component(dataset)
            if not is_deidentified(dataset):
                ctx.add_flag(
                    "DATASET_NO_DEIDENT",
                    dataset.bom_ref,
                    severity="error",
                    message=(
                        f"Dataset {dataset.name!r} has no evidence of "
                        "de-identification; HIPAA de-identification required."
                    ),
                )

        # A model's card sits in its own folder: the repository root's card, and
        # the card next to the weights of a model kept in a sub-folder (a Hugging
        # Face model folder: README.md + model.safetensors; QA stg4 q3 N3)
        for home in _model_homes(root):
            self._scan_card(ctx, home)

    def _scan_card(self, ctx: ScanContext, home: Path) -> None:
        root = ctx.root
        card_path = _find_model_card(home)
        # a card with no name: names the model after its folder (the repository's
        # name for the root's card)
        fallback = ctx.root_name if home == root else home.name
        if card_path is None:
            return
        card = parse_model_card(card_path, fallback)
        if card is None:
            return
        if ctx.has_ref(card.bom_ref):
            # two folders' cards name one model (or two names slug alike): the second
            # keeps its folder in its ref, then a number; refs stay slugs (M2)
            base = f"{card.bom_ref}-{ref_slug(home.relative_to(root).as_posix())}"
            card.bom_ref, n = base, 2
            while ctx.has_ref(card.bom_ref):
                card.bom_ref, n = f"{base}-{n}", n + 1

        config_params = parse_config(home / "config.json")
        weights = own_weight_files(root, card_path)
        model = _build_model(card, config_params, weights)
        # the card the model was read from: its row's location, and the mark of a
        # model its author documented (never a shadow / unknown model; q3 N4)
        card_rel = card_path.relative_to(root).as_posix()
        model.properties = {
            **(model.properties or {}),
            "aibom:model_card": card_rel,
            "discovery:source": card_rel,
        }
        ctx.add_component(model)
        if home == root:
            ctx.subject = card.application or MetadataComponent(
                name=card.name, version=card.version
            )
            ctx.properties = _bom_properties(card)
        else:
            # a sub-folder card adds BOM-level facts the root card did not state; it
            # never overrides them (review 6235087631 of #556, n3)
            for key, value in _bom_properties(card).items():
                ctx.properties.setdefault(key, value)

        # Link the model to each of ITS weight files (emitted as its own component by
        # the model-file scanner, which runs first) via a depends_on edge; a vendored
        # weight elsewhere in the repository is not this model's (review 6184914027 M2)
        for wf in weights:
            ref = model_file_ref(root, wf)
            if ctx.has_ref(ref):
                ctx.add_edge(model.bom_ref, REL_DEPENDS_ON, ref)

        # Edges: trained_on (declared datasets). A declared ref that resolves to
        # no component is a provenance gap -> flag it (advisory) rather than drop
        # the relationship silently.
        for ref in card.datasets:
            if ctx.has_ref(ref):
                ctx.add_edge(model.bom_ref, REL_TRAINED_ON, ref)
            else:
                ctx.add_flag(
                    "DATASET_DECLARED_NOT_FOUND",
                    model.bom_ref,
                    severity="warning",
                    message=(
                        f"Model {model.name!r} declares training dataset {ref!r} "
                        "but no matching dataset component was found "
                        "(expected a DATASET_CARD.md with that bom_ref)."
                    ),
                )
        # Edges: depends_on every discovered framework.
        for framework in ctx.components_of_kind("framework"):
            ctx.add_edge(model.bom_ref, REL_DEPENDS_ON, framework.bom_ref)

        # PHI as a GRAPH FACT: materialize clinical:processes_phi on the model
        # node (authoritative). A Phase-3 HIPAA check reads this property + the
        # served_by edge's service:baa, NEVER the MODEL_PHI_AT_INFERENCE flag
        # (which remains only as the scoring echo, parallel to this fact).
        if card.uses_sensitive_personal_information == "yes":
            model.properties = {
                **(model.properties or {}),
                "clinical:processes_phi": "true",
            }

        # Edge: served_by the inference service (its node carries service:baa,
        # so the HIPAA check can verify a PHI model is served by a BAA'd vendor).
        if card.served_by:
            _link_node(
                ctx,
                model.bom_ref,
                _service_node(card.served_by),
                REL_SERVED_BY,
                "SERVICE_REF_COLLISION",
            )

        # Edges: deployed_at each site (each node carries version/last_validated/
        # drift_status for multi-site governance).
        for site_spec in card.deployed_at:
            _link_node(
                ctx,
                model.bom_ref,
                _site_node(site_spec),
                REL_DEPLOYED_AT,
                "SITE_REF_COLLISION",
            )

        # Flags (semantic findings; scoring happens later).
        if not model.licenses:
            ctx.add_flag(
                "MODEL_NO_LICENSE",
                model.bom_ref,
                severity="error",
                message=f"Model {model.name!r} declares no license.",
            )
        tier = card.eu_ai_act_risk_tier or ""
        if "high" in tier.lower():
            ctx.add_flag(
                "MODEL_EU_AI_ACT_HIGH_RISK",
                model.bom_ref,
                severity="warning",
                message=(
                    f"Model {model.name!r} is EU AI Act high-risk ({tier}); "
                    "Annex IV technical documentation required."
                ),
            )
        if card.uses_sensitive_personal_information == "yes":
            ctx.add_flag(
                "MODEL_PHI_AT_INFERENCE",
                model.bom_ref,
                severity="warning",
                message=(
                    f"Model {model.name!r} uses sensitive personal information "
                    "(PHI) at inference; HIPAA BAA + §524B risk analysis required."
                ),
            )


__all__ = ["ModelRepoScanner"]
