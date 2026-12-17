"""Detect model weight files and hash them.

Recognizes the common serialized-weight formats. The detected file's SHA-256 is
attached to the model component (CycloneDX ``hashes[]``), giving the BOM an
integrity anchor for the weights.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from aibom.model.component import Hash
from aibom.scan.safe_files import open_regular, walk_files

# Weight/serialized-model suffixes (lowercased).
MODEL_FILE_SUFFIXES = frozenset(
    {".safetensors", ".onnx", ".pt", ".pth", ".gguf", ".bin", ".h5", ".pb"}
)

_CHUNK = 1 << 20  # 1 MiB streaming read


def find_model_files(root: Path) -> list[Path]:
    """Weight files under ``root``, sorted by path; links are never followed."""
    if not root.is_dir():
        return []
    return walk_files(root, keep=lambda p: p.suffix.lower() in MODEL_FILE_SUFFIXES)


def model_file_ref(root: Path, path: Path) -> str:
    """The bom-ref of a weight file: its repository-relative path, so two same-named
    files in different folders (``layer_0/weights_up.bin``, ``layer_1/weights_up.bin``)
    are two components (QA stg3 Q3-04). A file at the root keeps
    ``modelfile-<name>``."""
    return f"modelfile-{path.relative_to(root).as_posix().lower()}"


def sha256_hash(path: Path) -> Hash:
    """Return a CycloneDX-shaped SHA-256 :class:`Hash` for ``path``."""
    digest = hashlib.sha256()
    with open_regular(path) as fh:  # O_NOFOLLOW: never hashes a link's target
        for chunk in iter(lambda: fh.read(_CHUNK), b""):
            digest.update(chunk)
    return Hash(alg="SHA-256", content=digest.hexdigest())


__all__ = ["MODEL_FILE_SUFFIXES", "find_model_files", "model_file_ref", "sha256_hash"]
