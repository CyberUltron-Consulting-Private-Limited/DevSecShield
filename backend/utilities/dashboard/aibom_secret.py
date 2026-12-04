"""The secret mask a reader sees: at most 4 characters of a hardcoded key (QA stg3 Q3-07).

The engine now masks a key as ``sk-p…(51 chars)``. Scans stored before kept 6 characters (``sk-FAK…(47 chars)``) in
the finding's description; the PDF and the API print those descriptions, so they cut a stored mask back to 4
characters here. Signed BOM documents (CycloneDX, SPDX, SARIF) are served as stored, never rewritten.
"""

from __future__ import annotations

import re

# "<prefix>…(<n> chars)": the engine's mask (secret_scan._mask); the prefix is cut to its first 4 characters
_MASK = re.compile(r"([A-Za-z0-9_\-]{4})[A-Za-z0-9_\-]+…\((\d+) chars\)")


def remask(text: object) -> str:
    """``text`` with every secret mask keeping at most 4 characters of the value."""
    return _MASK.sub(r"\1…(\2 chars)", str(text or ""))


__all__ = ["remask"]
