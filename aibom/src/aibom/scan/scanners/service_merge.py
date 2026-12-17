"""Finalize scanner: one service per AI service the repository uses (QA stg3 Q3-10).

Two scanners can see the same service from two sides: the Terraform scanner lists
``AWS Bedrock`` (a ``aws_bedrock*`` resource in ``bda.tf``) while the endpoint scanner
lists ``Amazon Bedrock Runtime`` (the client in ``variables.tf``); the compose file
runs an ``Ollama`` container while the code calls "an Ollama server (endpoint
unknown)". The BOM listed each twice. Here the duplicates merge into the service
that carries the most facts (an endpoint / trust zone, or the container), its edges
and flags follow it, and ``discovery:also_found_in`` keeps every file that showed it.
A self-hosted Ollama server gets "Ollama (self-hosted)" as its provider when the scan
named none.

Lanes: components, edges and flags only (never scores).
"""

from __future__ import annotations

from pathlib import Path

from aibom.scan.registry import ScanContext, Scanner, register

_SERVICE_KINDS = frozenset({"service", "cloud_service", "endpoint", "container"})
OLLAMA_PROVIDER = "Ollama (self-hosted)"


def _is_bedrock(c: object) -> bool:
    if getattr(c, "kind", None) not in ("service", "cloud_service", "endpoint"):
        return False
    text = f"{getattr(c, 'bom_ref', '')} {getattr(c, 'name', '')}".lower()
    return "bedrock" in text


def _is_ollama_server(c: object) -> bool:
    if getattr(c, "kind", None) not in _SERVICE_KINDS:
        return False
    props = getattr(c, "properties", None) or {}
    name = (getattr(c, "name", "") or "").lower()
    return props.get("service:platform") == "ollama" or name.startswith("ollama")


def _endpoint_unknown(c: object) -> bool:
    """A server the scan knows nothing about but that it is called: no endpoint, no
    environment variable naming one, no default, no candidates. A server whose
    configurations disagree (``conflicting``) or that an environment variable / a
    default names is a server of its own, never merged."""
    props = getattr(c, "properties", None) or {}
    return props.get("service:endpoint_basis") == "unknown" and not any(
        props.get(k)
        for k in (
            "service:endpoint",
            "service:endpoint_env",
            "service:endpoint_default",
            "service:endpoint_candidates",
        )
    )


def _endpoint_known(c: object) -> bool:
    """A server the repository runs (a compose container) or whose endpoint was read."""
    props = getattr(c, "properties", None) or {}
    if getattr(c, "kind", None) == "container":
        return True
    return bool(props.get("service:endpoint")) and props.get(
        "service:endpoint_basis"
    ) not in ("unknown", "conflicting")


def _facts(c: object) -> int:
    props = getattr(c, "properties", None) or {}
    return sum(
        1
        for k in ("service:endpoint", "service:trust_zone", "service:authenticated")
        if props.get(k) and props.get(k) != "unknown"
    )


def _merge(ctx: ScanContext, keep: object, drop: list[object]) -> None:
    keep_ref = keep.bom_ref  # type: ignore[attr-defined]
    gone = {d.bom_ref for d in drop}  # type: ignore[attr-defined]
    props = dict(keep.properties or {})  # type: ignore[attr-defined]
    seen = [s for s in props.get("discovery:also_found_in", "").split(", ") if s]
    for d in drop:
        src = (d.properties or {}).get("discovery:source")  # type: ignore[attr-defined]
        if src and src != props.get("discovery:source") and src not in seen:
            seen.append(src)
        if not keep.publisher and d.publisher:  # type: ignore[attr-defined]
            keep.publisher = d.publisher  # type: ignore[attr-defined]
    if seen:
        props["discovery:also_found_in"] = ", ".join(sorted(seen))
    keep.properties = props  # type: ignore[attr-defined]
    ctx.components = [c for c in ctx.components if c.bom_ref not in gone]
    edges = []
    for e in ctx.edges:
        src = keep_ref if e.src in gone else e.src
        dst = keep_ref if e.dst in gone else e.dst
        if src == dst:
            continue
        moved = type(e)(src=src, rel=e.rel, dst=dst)
        if moved not in edges:
            edges.append(moved)
    ctx.edges = edges
    flags = []
    for f in ctx.flags:
        if f.target in gone:
            f = type(f)(
                code=f.code,
                target=keep_ref,
                severity=f.severity,
                message=f.message,
                advisory=f.advisory,
            )
        if not any(g.code == f.code and g.target == f.target for g in flags):
            flags.append(f)
    ctx.flags = flags


@register
class ServiceMerge(Scanner):
    name = "service-merge"
    order = 92  # after model-graph-link (90) linked models to their services
    level = 1

    def matches(self, root: Path) -> bool:
        return True

    def scan(self, ctx: ScanContext) -> None:
        bedrock = sorted(
            (c for c in ctx.components if _is_bedrock(c)),
            key=lambda c: (-_facts(c), c.bom_ref),
        )
        if len(bedrock) > 1:
            _merge(ctx, bedrock[0], bedrock[1:])
        servers = [c for c in ctx.components if _is_ollama_server(c)]
        unknown = [c for c in servers if _endpoint_unknown(c)]
        known = [c for c in servers if _endpoint_known(c)]
        if unknown and known:
            # the server the repository runs (its compose container), else the one
            # whose endpoint the scan read
            target = sorted(
                known, key=lambda c: (c.kind != "container", -_facts(c), c.bom_ref)
            )[0]
            _merge(ctx, target, unknown)
        for c in ctx.components:
            if _is_ollama_server(c) and (c.publisher or "").lower() in (
                "",
                "local",
                "self-hosted",
            ):
                c.publisher = OLLAMA_PROVIDER


__all__ = ["OLLAMA_PROVIDER", "ServiceMerge"]
