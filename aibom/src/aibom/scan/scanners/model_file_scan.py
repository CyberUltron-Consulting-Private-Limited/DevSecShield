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
from aibom.scan.parsers.model_file import find_model_files, sha256_hash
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
            ref = f"modelfile-{wf.name.lower()}"
            if ctx.has_ref(ref):  # de-dup same filename across subdirs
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


#: real model weights are megabytes; a smaller file is a test fixture or a stub
_FIXTURE_BYTES = 1 << 20


def _test_fixture(root: Path, comp: object) -> bool:
    """A weight file that is a test fixture: under a test path, named ``test_…``, or
    under 1 MiB (SmarterRouter's 3.7 KB ``test_model.gguf``; review 6152622568 of
    #530). Still listed, with no licence declared, but no finding to resolve."""
    rel = (getattr(comp, "properties", None) or {}).get("discovery:source", "")
    path = root / rel if rel else None
    name = (getattr(comp, "name", "") or "").lower()
    if name.startswith("test_") or (path is not None and is_test_path(path, root)):
        return True
    try:
        return path is not None and path.stat().st_size < _FIXTURE_BYTES
    except OSError:
        return False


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
