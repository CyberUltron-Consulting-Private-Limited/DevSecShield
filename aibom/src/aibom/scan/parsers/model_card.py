"""Parse a ``MODEL_CARD.md`` front-matter block into model metadata.

The card owns model identity, lineage (pedigree), quantitative metrics, the
``considerations`` block, and the clinical/regulatory extension fields.
``modelParameters`` (architecture/task/io) come from ``config.json`` and are
merged by the pipeline. Returns a plain :class:`ParsedModelCard` so the pipeline
stays the single place that assembles Pydantic components.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aibom.model.component import (
    Considerations,
    EthicalConsideration,
    ExternalReference,
    FairnessAssessment,
    MetadataComponent,
    PedigreeAncestor,
    PerformanceMetric,
)
from aibom.scan.parsers.frontmatter import split_frontmatter
from aibom.scan.parsers.licenses import license_choice
from aibom.scan.safe_files import read_text


@dataclass
class ParsedModelCard:
    """Normalized model-card data (front-matter), pre-merge with config.json."""

    bom_ref: str
    name: str
    version: str | None = None
    publisher: str | None = None
    licenses: list[dict] | None = None
    datasets: list[str] = field(default_factory=list)
    external_references: list[ExternalReference] = field(default_factory=list)
    application: MetadataComponent | None = None
    performance_metrics: list[PerformanceMetric] = field(default_factory=list)
    considerations: Considerations | None = None
    pedigree_ancestors: list[PedigreeAncestor] = field(default_factory=list)
    # clinical / regulatory extensions
    intended_use: str | None = None
    modality: str | None = None
    body_part: str | None = None
    pacs_ae_title: str | None = None
    fda_product_code: str | None = None
    device_class: str | None = None
    eu_ai_act_risk_tier: str | None = None
    uses_sensitive_personal_information: str | None = None
    human_oversight: str | None = None
    # Deployment graph: the inference service that serves the model (with BAA
    # status) and the sites where it is deployed (with validation/drift state).
    served_by: dict[str, Any] | None = None
    deployed_at: list[dict[str, Any]] = field(default_factory=list)


def _opt_str(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _metrics(raw: Any) -> list[PerformanceMetric]:
    out: list[PerformanceMetric] = []
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("type") and "value" in item:
                out.append(
                    PerformanceMetric(
                        type=str(item["type"]),
                        value=str(item["value"]),
                        slice=_opt_str(item.get("slice")),
                    )
                )
    return out


def _considerations(raw: Any) -> Considerations | None:
    if not isinstance(raw, dict):
        return None
    ethical = [
        EthicalConsideration(
            name=str(e["name"]),
            mitigation_strategy=_opt_str(e.get("mitigation_strategy")),
        )
        for e in raw.get("ethical_considerations", []) or []
        if isinstance(e, dict) and e.get("name")
    ]
    fairness = [
        FairnessAssessment(
            group_at_risk=_opt_str(f.get("group_at_risk")),
            benefits=_opt_str(f.get("benefits")),
            harms=_opt_str(f.get("harms")),
            mitigation_strategy=_opt_str(f.get("mitigation_strategy")),
        )
        for f in raw.get("fairness_assessments", []) or []
        if isinstance(f, dict)
    ]
    return Considerations(
        users=[str(u) for u in raw.get("users", []) or []],
        use_cases=[str(u) for u in raw.get("use_cases", []) or []],
        technical_limitations=[
            str(t) for t in raw.get("technical_limitations", []) or []
        ],
        ethical_considerations=ethical,
        fairness_assessments=fairness,
    )


def _pedigree(raw: Any) -> list[PedigreeAncestor]:
    out: list[PedigreeAncestor] = []
    if isinstance(raw, list):
        for a in raw:
            if isinstance(a, dict) and a.get("name"):
                out.append(
                    PedigreeAncestor(
                        name=str(a["name"]),
                        version=_opt_str(a.get("version")),
                        type=str(a.get("type", "machine-learning-model")),
                    )
                )
    return out


def _external_refs(raw: Any) -> list[ExternalReference]:
    out: list[ExternalReference] = []
    if isinstance(raw, list):
        for r in raw:
            if isinstance(r, dict) and r.get("url"):
                out.append(
                    ExternalReference(
                        url=str(r["url"]),
                        type=str(r.get("type", "other")),
                        comment=_opt_str(r.get("comment")),
                    )
                )
    return out


def _application(raw: Any) -> MetadataComponent | None:
    if not isinstance(raw, dict) or not raw.get("name"):
        return None
    return MetadataComponent(
        type=str(raw.get("type", "application")),
        name=str(raw["name"]),
        version=_opt_str(raw.get("version")),
    )


#: Hugging Face model-card metadata keys that only a model card has (the Hub's
#: ``README.md`` front matter): a README with one of them is a model card
HF_MODEL_KEYS = frozenset(
    {"library_name", "pipeline_tag", "base_model", "model-index", "model_name"}
)
#: generic keys: a README with only these is a model card only when its own folder
#: holds a weight file (review 6235087631 of #556, M1)
HF_GENERIC_KEYS = frozenset({"license", "license_name", "name"})
#: keys of a Hugging Face Space or dataset card: such a README is never a model card
#: (a Space's ``title / sdk / app_file / license`` README is an application's)
HF_NOT_MODEL_KEYS = frozenset(
    {
        "sdk",
        "sdk_version",
        "app_file",
        "app_port",
        "python_version",
        "task_categories",
        "task_ids",
        "pretty_name",
        "dataset_info",
        "configs",
        "size_categories",
        "source_datasets",
        "annotations_creators",
    }
)


def readme_is_model_card(fm: dict[str, Any], has_weights: bool) -> bool:
    """Whether a ``README.md`` front matter ``fm`` is a model card: a model-specific
    key, or a generic one (``license`` / ``name``) beside weights in the README's own
    folder; never a Space or dataset card. The repository root gets no special pass."""
    keys = set(fm)
    if keys & HF_NOT_MODEL_KEYS:
        return False
    if keys & HF_MODEL_KEYS:
        return True
    return has_weights and bool(keys & HF_GENERIC_KEYS)


_SLUG = re.compile(r"[^a-z0-9._-]+")


def ref_slug(text: str) -> str:
    """A bom-ref fragment from a display name: lower case, ``[a-z0-9._-]`` only (any
    other run is ``-``), so SPDX turns it into a valid IRI (review 6235087631, M2)."""
    return _SLUG.sub("-", text.lower()).strip("-") or "unnamed"


def card_name(fm: dict[str, Any], body: str) -> str | None:
    """The model's name a card states: ``name:``, the Hub's ``model_name:`` or
    ``model-index[0].name``, else the card's first ``# heading``."""
    name = _opt_str(fm.get("name")) or _opt_str(fm.get("model_name"))
    if name:
        return name
    index = fm.get("model-index")
    if isinstance(index, list) and index and isinstance(index[0], dict):
        name = _opt_str(index[0].get("name"))
        if name:
            return name
    for line in body.splitlines():
        if line.startswith("# "):
            return _opt_str(line[2:].strip().strip("#").strip())
        if line.strip():
            break  # a heading counts only as the card's first line
    return None


def parse_model_card(
    path: Path, fallback_name: str | None = None
) -> ParsedModelCard | None:
    """Parse a model card. Returns None if absent or not a card.

    A card names its model with ``name:`` (or the Hub's ``model_name:`` /
    ``model-index`` or its first heading). A Hugging Face card often has none of
    them (``license: apache-2.0`` only): its model is named ``fallback_name``,
    the folder (or repository) the card describes (QA staging round 4, q3 N3). A
    file with no front matter at all states nothing and is not a card."""
    text = read_text(path)  # None: absent, a link or not a regular file
    if text is None:
        return None
    fm, body = split_frontmatter(text)
    name = card_name(fm, body) if fm else None
    if not name and fm:
        name = _opt_str(fallback_name)
    if not name:
        return None

    licenses = None
    lic = _opt_str(fm.get("license"))
    if lic:
        licenses = [license_choice(lic)]

    clinical = fm.get("clinical") or {}
    regulatory = fm.get("regulatory") or {}
    clinical = clinical if isinstance(clinical, dict) else {}
    regulatory = regulatory if isinstance(regulatory, dict) else {}

    return ParsedModelCard(
        bom_ref=_opt_str(fm.get("bom_ref")) or f"model-{ref_slug(name)}",
        name=name,
        version=_opt_str(fm.get("version")),
        publisher=_opt_str(fm.get("publisher")),
        licenses=licenses,
        datasets=[str(d) for d in fm.get("datasets", []) or []],
        external_references=_external_refs(fm.get("external_references")),
        application=_application(fm.get("application")),
        performance_metrics=_metrics(fm.get("performance_metrics")),
        considerations=_considerations(fm.get("considerations")),
        pedigree_ancestors=_pedigree(fm.get("pedigree_ancestors")),
        intended_use=_opt_str(clinical.get("intended_use")),
        modality=_opt_str(clinical.get("modality")),
        body_part=_opt_str(clinical.get("body_part")),
        pacs_ae_title=_opt_str(clinical.get("pacs_ae_title")),
        fda_product_code=_opt_str(regulatory.get("fda_product_code")),
        device_class=_opt_str(regulatory.get("device_class")),
        eu_ai_act_risk_tier=_opt_str(regulatory.get("eu_ai_act_risk_tier")),
        uses_sensitive_personal_information=_opt_str(
            clinical.get("uses_sensitive_personal_information")
        ),
        human_oversight=_opt_str(clinical.get("human_oversight")),
        served_by=(
            fm.get("served_by") if isinstance(fm.get("served_by"), dict) else None
        ),
        deployed_at=[s for s in (fm.get("deployed_at") or []) if isinstance(s, dict)],
    )


__all__ = [
    "HF_GENERIC_KEYS",
    "HF_MODEL_KEYS",
    "HF_NOT_MODEL_KEYS",
    "ParsedModelCard",
    "card_name",
    "parse_model_card",
    "readme_is_model_card",
    "ref_slug",
]
