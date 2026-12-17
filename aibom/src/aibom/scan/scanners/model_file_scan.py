"""Scanner: serialized model WEIGHT FILES -> one component per artifact.

A complete model-file SBOM lists every weight/serialization artifact a repo ships
(``.safetensors`` / ``.onnx`` / ``.bin`` / ``.h5`` / ``.pt`` + ONNX/OpenVINO
quantization variants), each with its own integrity hash — not just the logical
model. Card-independent (an HF model repo whose README is not a parseable model
card still ships weights), so it runs as its own scanner and the model-repo
scanner links the model to these files via ``depends_on``.

Lanes (``aibom/contract/lanes``): emits components only, never scores.
"""

from __future__ import annotations

from pathlib import Path

from aibom.model.component import ModelFileComponent
from aibom.scan.parsers.model_file import find_model_files, model_file_ref, sha256_hash
from aibom.scan.path_roles import is_test_path
from aibom.scan.registry import ScanContext, Scanner, register


@register
class ModelFileScanner(Scanner):
    name = "model-file"
    order = 15  # before model-repo (20) so the model can depends_on the files
    level = 1

    def matches(self, root: Path) -> bool:
        return bool(find_model_files(root))

    def scan(self, ctx: ScanContext) -> None:
        for wf in find_model_files(ctx.root):
            # keyed by the repository-relative path: every weight file is listed, each
            # with its own hash (same-named files in different folders included)
            ref = model_file_ref(ctx.root, wf)
            if ctx.has_ref(ref):
                continue
            # Relative path so the adapter can populate finding.location
            # (discovery:source → location). Without this, hash-named .bin
            # weight files land in Shadow AI with an empty Location field.
            rel = wf.relative_to(ctx.root).as_posix()
            ctx.add_component(
                ModelFileComponent(
                    bom_ref=ref,
                    name=wf.name,
                    hashes=[sha256_hash(wf)],
                    properties={
                        "model:weight_file": "true",
                        "discovery:source": rel,
                    },
                )
            )


def _test_fixture(root: Path, comp: object) -> bool:
    """A weight file that is a test fixture: under a test path or named ``test_…``
    (SmarterRouter's ``test_model.gguf``; review 6152622568 of #530). Still listed,
    with no licence declared, but no finding to resolve. Size is no test: the same
    repository's generated ``weights_*.bin`` are 512 bytes and are the N4 finding."""
    rel = (getattr(comp, "properties", None) or {}).get("discovery:source", "")
    name = (getattr(comp, "name", "") or "").lower()
    return name.startswith("test_") or (bool(rel) and is_test_path(root / rel, root))


@register
class WeightFileLicence(Scanner):
    """Finalize: a weight file no licensed model card in the repository covers has no
    licence anyone declared (QA round 3, N4: four such files scored 14 / A "Low risk"
    with "Unlicensed 0"). Flags ``MODEL_FILE_NO_LICENSE`` (weighted as a library that
    declares no licence: medium), so it counts in the posture and as unlicensed. A
    weight file of a carded model takes the card's licence (or the model's own
    ``MODEL_NO_LICENSE``), never a second flag."""

    name = "weight-file-licence"
    order = 95  # after the model-repo scanner linked carded models to their weights
    level = 1

    def matches(self, root: Path) -> bool:
        return True

    def scan(self, ctx: ScanContext) -> None:
        files = [c for c in ctx.components if c.kind == "model_file" and not c.licenses]
        if not files:
            return
        models = {c.bom_ref for c in ctx.components if c.kind == "model"}
        covered = {e.dst for e in ctx.edges if e.src in models}
        for comp in files:
            if comp.bom_ref in covered or _test_fixture(ctx.root, comp):
                continue
            ctx.add_flag(
                "MODEL_FILE_NO_LICENSE",
                comp.bom_ref,
                severity="warning",
                message=(
                    f"Weight file {comp.name!r} has no licence: no model card or "
                    "licence in the repository covers it, so its terms of use are "
                    "unknown."
                ),
            )


__all__ = ["ModelFileScanner", "WeightFileLicence"]
