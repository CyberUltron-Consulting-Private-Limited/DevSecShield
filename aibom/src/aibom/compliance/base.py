"""Compliance-check foundation: the ``Requirement`` / ``CheckResult`` contract,
the ``_CHECK_REGISTRY``, and the shared **graph** helpers every check uses.

HARD RULE (``aibom/contract/lanes`` + ``/phi``): a check reads the GRAPH —
component fields, ``.properties[...]``, and edges via ``ScanResult`` helpers —
and decides ``pass`` / ``fail`` / ``na`` from that. A check NEVER reads
``result.flags`` (flags are the scoring echo only). Checks are PURE: no I/O, no
network, deterministic; identical graph in → identical verdict out.

A framework checker is one file that defines ``Requirement`` constants and
``@register_check(req)``-decorated pure functions; importing
:mod:`aibom.compliance` self-registers all five (mirrors the scanner / reporter
registries). Coverage math + ``ScanResult.compliance`` assembly live in
:mod:`aibom.compliance.engine`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from aibom.emit._disclaimer import ADVISORY_DISCLAIMER, CBOM_DISCLAIMER
from aibom.model.component import (
    CloudServiceComponent,
    DatasetComponent,
    EndpointComponent,
    FrameworkComponent,
    InfraComponent,
    ModelComponent,
    ServiceComponent,
    is_deidentified,
    is_model_mention,
)
from aibom.model.result import (
    REL_DEPENDS_ON,
    REL_DEPLOYED_AT,
    REL_SERVED_BY,
    REL_TRAINED_ON,
    ScanResult,
)

__all__ = [
    "ADVISORY_DISCLAIMER",
    "CBOM_DISCLAIMER",
    "Verdict",
    "Requirement",
    "CheckResult",
    "Check",
    "register_check",
    "register_manual",
    "register_applicability",
    "applicability_for",
    "checks_for",
    "PASS",
    "FAIL",
    "NA",
    "OUT_OF_SCOPE",
    "NOT_EVIDENCEABLE",
    "healthcare_profile",
    "vendor_accountability",
    "models",
    "clinical_models",
    "unidentified_models",
    "needs_identification",
    "UNIDENTIFIED_NOTE",
    "datasets",
    "frameworks",
    "services",
    "sites",
    "phi_models",
    "trained_datasets",
    "serving_services",
    "deployed_sites",
    "depends_on_frameworks",
    "is_deidentified",
    "external_serving_services",
    "has_license",
]

Verdict = Literal[
    "pass",  # graph-evidenced satisfied
    "pass_with_evidence",  # satisfied by an uploaded attestation (counts as pass)
    "fail",  # the graph shows the requirement unmet
    "out_of_scope",  # the framework does NOT apply to this artifact
    "not_bom_evidenceable",  # process evidence a BOM scan cannot see (attestable)
    "na",  # truly neither of the above (rare)
]


@dataclass(frozen=True)
class Requirement:
    """One regulatory requirement, anchored to a framework + primary source."""

    id: str
    framework: str  # canonical key, e.g. "hipaa", "eu_ai_act_annexIV"
    title: str
    source: str  # citation, e.g. "Annex IV §2 / Art 10"
    # The healthcare profile's wording (BAA, MDR, PHI), shown only for an AI BOM
    # with clinical / regulatory metadata; every other AI BOM gets ``title``.
    healthcare_title: str | None = None
    healthcare_source: str | None = None

    def title_for(self, r: object) -> str:
        """The title shown for this scan's profile."""
        if self.healthcare_title and healthcare_profile(r):
            return self.healthcare_title
        return self.title

    def source_for(self, r: object) -> str:
        """The citation shown for this scan's profile."""
        if self.healthcare_source and healthcare_profile(r):
            return self.healthcare_source
        return self.source


@dataclass(frozen=True)
class CheckResult:
    """A check verdict + the graph evidence that justifies it."""

    verdict: Verdict
    evidence: str
    refs: tuple[str, ...] = field(default_factory=tuple)


#: A check: pure function of (graph, requirement) -> verdict. NEVER reads flags.
Check = Callable[[ScanResult, Requirement], CheckResult]

_CHECK_REGISTRY: dict[str, list[tuple[Requirement, Check]]] = {}


def register_check(requirement: Requirement) -> Callable[[Check], Check]:
    """Decorator: register a pure check under ``requirement.framework``."""

    def _decorate(fn: Check) -> Check:
        _CHECK_REGISTRY.setdefault(requirement.framework, []).append((requirement, fn))
        return fn

    return _decorate


def checks_for(framework: str) -> list[tuple[Requirement, Check]]:
    """The registered (requirement, check) pairs for a framework (in order)."""
    return list(_CHECK_REGISTRY.get(framework, []))


def register_manual(requirement: Requirement, note: str) -> None:
    """Register a requirement whose evidence is PROCESS, not in the BOM.

    Returns ``not_bom_evidenceable`` (excluded from coverage, reported as its own
    count) — honest: never a false pass/fail, and DISTINCT from a generic ``na``.
    An uploaded attestation for this requirement flips it to ``pass_with_evidence``
    (see :func:`aibom.compliance.engine.run_framework`).
    """

    @register_check(requirement)
    def _manual(r: ScanResult, req: Requirement) -> CheckResult:
        return NOT_EVIDENCEABLE(note)


# --------------------------------------------------------------------------- #
# Framework APPLICABILITY (out-of-scope gate). A framework whose predicate is
# False does not apply to the artifact -> ALL its requirements are out_of_scope
# (NOT fail, NOT generic na). e.g. GMLP/§524B on a vector DB with no clinical model.
# --------------------------------------------------------------------------- #

_APPLICABILITY: dict[str, tuple[Callable[[ScanResult], bool], str]] = {}


def register_applicability(
    framework: str, predicate: Callable[[ScanResult], bool], out_of_scope_reason: str
) -> None:
    """Register a framework's applicability predicate + its out-of-scope reason."""
    _APPLICABILITY[framework] = (predicate, out_of_scope_reason)


def applicability_for(
    framework: str,
) -> tuple[Callable[[ScanResult], bool], str] | None:
    """The (predicate, reason) for a framework, or None if it always applies."""
    return _APPLICABILITY.get(framework)


# --------------------------------------------------------------------------- #
# Verdict constructors (concise, readable check bodies)
# --------------------------------------------------------------------------- #


def PASS(evidence: str, refs: list[str] | None = None) -> CheckResult:
    return CheckResult("pass", evidence, tuple(refs or ()))


def FAIL(evidence: str, refs: list[str] | None = None) -> CheckResult:
    return CheckResult("fail", evidence, tuple(refs or ()))


def NA(evidence: str, refs: list[str] | None = None) -> CheckResult:
    return CheckResult("na", evidence, tuple(refs or ()))


def OUT_OF_SCOPE(evidence: str, refs: list[str] | None = None) -> CheckResult:
    """The framework does not apply to this artifact (NOT a fail, NOT a generic NA)."""
    return CheckResult("out_of_scope", evidence, tuple(refs or ()))


def vendor_accountability(r: ScanResult, ms: list[ModelComponent]) -> CheckResult:
    """Outside the healthcare profile: is each externally-served model's vendor
    contractually accountable (a DPA / outsourcing agreement)? A service node that
    records the contract (``service:dpa``, ``service:contract`` or ``service:baa``
    = ``"true"``) passes. The contract itself is never visible in code, so without
    that fact the requirement needs evidence (attestable), never a fail."""
    served = [m for m in ms if external_serving_services(r, m)]
    if not served:
        return NA("no externally-served models to assess vendor accountability")
    keys = ("service:dpa", "service:contract", "service:baa")

    def self_hosted(m: ModelComponent) -> bool:
        # every service outside the machine is a self-hosted model server (a remote
        # Ollama): there is no vendor; who operates the host is the evidence
        # (review 6063080163 of #498, m3)
        return all(
            (s.properties or {}).get("service:kind") == "model_server"
            for s in external_serving_services(r, m)
        )

    missing = [
        m
        for m in served
        if not any(
            (s.properties or {}).get(k) == "true"
            for s in external_serving_services(r, m)
            for k in keys + ("service:operator_attested",)
        )
    ]
    if not missing:
        return PASS(
            "every externally-served model's vendor records a contract "
            "(DPA / outsourcing agreement) or its self-hosted operator",
            [m.bom_ref for m in served],
        )
    hosted = [m.bom_ref for m in missing if self_hosted(m)]
    vendor = [m.bom_ref for m in missing if not self_hosted(m)]
    parts = []
    if vendor:
        parts.append(
            f"{len(vendor)} served model(s): the vendor contract (DPA / outsourcing "
            "agreement) is not visible in code; attach it as evidence"
        )
    if hosted:
        parts.append(
            f"{len(hosted)} model(s) on a self-hosted model server: no vendor; attest "
            "who operates the host and its access controls (hosting evidence)"
        )
    return NOT_EVIDENCEABLE("; ".join(parts), vendor + hosted)


def NOT_EVIDENCEABLE(evidence: str, refs: list[str] | None = None) -> CheckResult:
    """Process evidence a BOM scan cannot see (attestable -> pass_with_evidence)."""
    return CheckResult("not_bom_evidenceable", evidence, tuple(refs or ()))


# --------------------------------------------------------------------------- #
# Shared GRAPH helpers (read-only; NO flags). Checks compose these.
# --------------------------------------------------------------------------- #


def healthcare_profile(r: object) -> bool:
    """An AI BOM with clinical / regulatory healthcare metadata: the one profile whose
    reports may use healthcare terms (BAA, MDR, PHI, HIPAA, FDA). The same test as
    the disclaimer's (``emit/_disclaimer.disclaimer_of``)."""
    # imported here: the module import line above is #484's verbatim (one merge, no
    # conflict)
    from aibom.emit._disclaimer import HEALTHCARE_AIBOM_DISCLAIMER, disclaimer_of

    return disclaimer_of(r) == HEALTHCARE_AIBOM_DISCLAIMER


def models(r: ScanResult) -> list[ModelComponent]:
    """The models the application uses (catalog / test mentions are not checked)."""
    return [
        c
        for c in r.components
        if isinstance(c, ModelComponent) and not is_model_mention(c)
    ]


def model_components(r: ScanResult) -> list[Any]:
    """Every model component the BOM lists as ``machine-learning-model``: the models the
    application uses and every weight file (QA stg3 Q3-05: the licence, model-card and
    integrity checks read the one model in use while the BOM listed four unlicensed,
    uncarded weight files). The checks' counts then match the BOM's "Models"."""
    files = [c for c in r.components if getattr(c, "kind", None) == "model_file"]
    return [*models(r), *files]


_PARENTS: dict[tuple[int, int, int], dict[str, list[ModelComponent]]] = {}


def _parent_models(r: ScanResult, comp: Any) -> list[ModelComponent]:
    """The models in use that depend on a weight file (an edge from the model). One
    index per result (the checks ask for every weight file: a scan per call was
    quadratic on a large imported BOM; review 6184914027 of #549, M3)."""
    key = (id(r), len(r.components), len(r.edges))
    index = _PARENTS.get(key)
    if index is None:
        by_ref = {m.bom_ref: m for m in models(r)}
        index = {}
        for e in r.edges:
            m = by_ref.get(e.src)
            if m is not None and m not in index.setdefault(e.dst, []):
                index[e.dst].append(m)
        _PARENTS.clear()  # one result at a time: never grows
        _PARENTS[key] = index
    return list(index.get(getattr(comp, "bom_ref", None) or "", []))


def model_licensed(r: ScanResult, comp: Any) -> bool:
    """A model declares a licence; a weight file declares one or takes the licence of
    the licensed model it belongs to."""
    if has_license(comp):
        return True
    if getattr(comp, "kind", None) == "model_file":
        return any(has_license(m) for m in _parent_models(r, comp))
    return False


def _card_described(m: Any) -> bool:
    card = getattr(m, "model_card", None)
    return bool(card and (card.model_architecture or card.task))


def model_carded(r: ScanResult, comp: Any) -> bool:
    """A model's card gives a technical description (architecture or task); a weight
    file is described by the card of the model it belongs to."""
    if getattr(comp, "kind", None) == "model_file":
        return any(_card_described(m) for m in _parent_models(r, comp))
    return _card_described(comp)


def model_hashed(comp: Any) -> bool:
    """A model component carries an integrity hash (a weight file always does)."""
    return bool(getattr(comp, "hashes", None))


UNIDENTIFIED_NOTE = (
    "AI model use detected; model not identified (library default applies)"
)


def unidentified_models(r: ScanResult) -> list[ModelComponent]:
    """Models in use whose identity is unknown: a client built with no model argument
    (``ChatOpenAI()``) runs the library's default model (``model:identified`` =
    ``false``, recorded by the net-env scanner; #498 round 3)."""
    return [
        m for m in models(r) if (m.properties or {}).get("model:identified") == "false"
    ]


def needs_identification(r: ScanResult, cr: CheckResult) -> CheckResult:
    """A PASS that vouches for an unidentified model cannot stand: nothing about the
    model is known, so the requirement needs information (attestable), never a pass.
    A FAIL whose every failing model is unidentified fails only because the model is
    not known: it needs information too. A FAIL on an identified model stays a FAIL."""
    if cr.verdict not in ("pass", "fail"):
        return cr
    unknown = {m.bom_ref: m for m in unidentified_models(r)}
    hit = [ref for ref in cr.refs if ref in unknown]
    if not hit or (cr.verdict == "fail" and len(hit) != len(cr.refs)):
        return cr
    calls = "; ".join(
        (unknown[ref].properties or {}).get("discovery:snippet", unknown[ref].name)
        for ref in hit
    )
    reasons = sorted({
        r.strip()
        for ref in hit
        for r in (unknown[ref].properties or {})
        .get("model:unidentified_reason", "library default applies")
        .replace("library default model applies", "library default applies")
        .split(";")
    })
    note = f"AI model use detected; model not identified ({', '.join(reasons)})"
    return NOT_EVIDENCEABLE(
        f"{note}: {calls}. Name the model to evidence this requirement "
        f"for it (otherwise: {cr.evidence})",
        list(cr.refs),
    )


def clinical_models(r: ScanResult) -> list[ModelComponent]:
    """Models that are CLINICAL / medical-AI (SaMD) — the applicability anchor for
    GMLP / FDA §524B. A model qualifies if it carries any ``clinical:`` /
    ``regulatory:`` graph property OR a clinical model-card field (intended use,
    modality, device class, FDA product code). Generic embedding / LLM model
    references (e.g. chroma's) carry none -> those frameworks are out_of_scope.
    """
    out: list[ModelComponent] = []
    for m in models(r):
        props = m.properties or {}
        mc = m.model_card
        if (
            any(k.startswith(("clinical:", "regulatory:")) for k in props)
            or mc.intended_use
            or mc.modality
            or mc.device_class
            or mc.fda_product_code
        ):
            out.append(m)
    return out


def datasets(r: ScanResult) -> list[DatasetComponent]:
    return [c for c in r.components if isinstance(c, DatasetComponent)]


def frameworks(r: ScanResult) -> list[FrameworkComponent]:
    return [c for c in r.components if isinstance(c, FrameworkComponent)]


def services(r: ScanResult) -> list[ServiceComponent]:
    return [c for c in r.components if isinstance(c, ServiceComponent)]


def sites(r: ScanResult) -> list[InfraComponent]:
    return [c for c in r.components if isinstance(c, InfraComponent)]


def phi_models(r: ScanResult) -> list[ModelComponent]:
    """Models in HIPAA scope — the applicability gate (``aibom/contract/phi``).

    Fails CLOSED: a model is in scope when it carries the authoritative
    ``clinical:processes_phi`` graph fact OR any ``trained_on`` dataset is
    explicitly PHI-labeled and not de-identified. So a card that omits / sets
    ``noAssertion`` on the PHI field cannot silently void the whole framework
    when the dataset graph plainly indicates PHI. When this is empty, no PHI is
    in scope and every HIPAA check returns ``na``.
    """
    out: list[ModelComponent] = []
    for m in models(r):
        if (m.properties or {}).get("clinical:processes_phi") == "true":
            out.append(m)
            continue
        ds = [
            c
            for c in r.neighbors(m.bom_ref, REL_TRAINED_ON)
            if isinstance(c, DatasetComponent)
        ]
        if any(
            d.has_sensitive_personal_information == "yes" and not is_deidentified(d)
            for d in ds
        ):
            out.append(m)
    return out


def trained_datasets(r: ScanResult, m: ModelComponent) -> list[DatasetComponent]:
    return [
        c
        for c in r.neighbors(m.bom_ref, REL_TRAINED_ON)
        if isinstance(c, DatasetComponent)
    ]


_SERVING_KINDS = (ServiceComponent, CloudServiceComponent, EndpointComponent)


def serving_services(
    r: ScanResult, m: ModelComponent
) -> list[ServiceComponent | CloudServiceComponent | EndpointComponent]:
    """The services a model is ``served_by``: a carded inference service, a vendor
    API the code calls (net-env ``cloud_service``) or an endpoint. QA round 2 Q2-06:
    only ``ServiceComponent`` counted, so a model served by the OpenAI API or Amazon
    Bedrock read as "not externally served" (RBI FREEAI-19-1, NIST GV-2: na)."""
    return [
        c
        for c in r.neighbors(m.bom_ref, REL_SERVED_BY)
        if isinstance(c, _SERVING_KINDS)
    ]


def external_serving_services(
    r: ScanResult, m: ModelComponent
) -> list[ServiceComponent | CloudServiceComponent | EndpointComponent]:
    """Serving services outside the application's trust boundary: a loopback
    endpoint (``service:trust_zone`` local, e.g. Ollama) is not a third party."""
    return [
        c
        for c in serving_services(r, m)
        if (c.properties or {}).get("service:trust_zone") != "local"
    ]


def deployed_sites(r: ScanResult, m: ModelComponent) -> list[InfraComponent]:
    return [
        c
        for c in r.neighbors(m.bom_ref, REL_DEPLOYED_AT)
        if isinstance(c, InfraComponent)
    ]


def depends_on_frameworks(r: ScanResult, m: ModelComponent) -> list[FrameworkComponent]:
    return [
        c
        for c in r.neighbors(m.bom_ref, REL_DEPENDS_ON)
        if isinstance(c, FrameworkComponent)
    ]


def has_license(c: object) -> bool:
    return bool(getattr(c, "licenses", None))
