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


#: a secret kind the engine stored as a row's name before it named keys for people -> the label it prints now
#: (aibom ``scan/scanners/secret_scan.SECRET_KINDS``; a backend test keeps the two equal)
SECRET_LABELS = {
    "anthropic_api_key": "Anthropic API key",
    "openai_api_key": "OpenAI API key",
    "huggingface_token": "Hugging Face access token",
    "aws_access_key_id": "AWS access key ID",
    "generic_credential": "Hardcoded credential",
}
#: the engine's remediation for a leaked key (aibom ``secret_scan.SECRET_FIX``)
SECRET_FIX = (
    "Rotate or revoke this credential at its provider now (it is exposed to everyone "
    "who can read the repository or its history), remove it from the code and from "
    "the git history (git filter-repo or BFG), and load it at run time from a secret "
    "manager or an environment variable."
)
_SECRET_TYPES = ("secret_credential", "secret")
_PROVIDERS = {"aws_access_key_id": "aws", "openai_api_key": "openai", "anthropic_api_key": "anthropic",
              "huggingface_token": "huggingface"}


def restore_secret_row(row: object) -> object:
    """A copy of an AI BOM row stored before this build with its secret named for people and the rotate / revoke fix
    (review 6235087631 of #556, m2: a stored ``aws_access_key_id`` row kept its raw name and the AI-governance fix on
    the page, the API and the PDF). Any other row is returned as it is."""
    if not isinstance(row, dict):
        return row
    kind_type = str(row.get("component_type") or row.get("asset_type") or "").lower()
    kind = str(row.get("component_kind") or row.get("asset_kind") or "").lower()
    if kind_type not in _SECRET_TYPES and kind != "secret":
        return row
    out = dict(row)
    for key in ("component_name", "asset_name", "title"):
        raw = str(out.get(key) or "")
        if raw in SECRET_LABELS:
            if str(out.get("source") or "").lower() == "credential" and raw in _PROVIDERS:
                out["source"] = _PROVIDERS[raw]  # an AWS access key is AWS's (QA stg4 q3 N5)
            if isinstance(out.get("description"), str):
                out["description"] = out["description"].replace(f"Hardcoded {raw} ", f"Hardcoded {SECRET_LABELS[raw]} ")
            out[key] = SECRET_LABELS[raw]
    fix = str(out.get("suggested_fix") or "").strip()
    if not fix or "bring it under AI governance" in fix:
        out["suggested_fix"] = SECRET_FIX
    return out


__all__ = ["SECRET_FIX", "SECRET_LABELS", "remask", "restore_secret_row"]
