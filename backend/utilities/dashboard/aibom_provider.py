"""Resolve concrete AI-BOM ModelProvider labels (never ``unknown``).

Mirrors ``aibom.integrations.devsecshield._provider`` so legacy persisted scans
(source=unknown) remapped at read time match new adapter emissions.
"""

from __future__ import annotations

from typing import Any

# Concrete ModelProvider values emitters/resolvers may return (legacy ``unknown``
# is remapped away). Keep in sync with RabbitMQ/worker/helpers/context/enums.py.
KNOWN_PROVIDERS = frozenset(
    {
        "openai",
        "anthropic",
        "bedrock",
        "vertex",
        "cohere",
        "mistral",
        "huggingface",
        "azure",
        "ollama",
        "google",
        "groq",
        "together",
        "openrouter",
        "deepseek",
        "xai",
        "alibaba",
        "pypi",
        "credential",
        "aws",
        "local",
    }
)

_CLOUD_NEEDLES: tuple[tuple[str, str], ...] = (
    ("anthropic", "anthropic"),
    ("claude", "anthropic"),
    ("bedrock", "bedrock"),
    ("amazon-bedrock", "bedrock"),
    ("aws-bedrock", "bedrock"),
    ("azure", "azure"),
    ("vertex", "vertex"),
    ("cohere", "cohere"),
    ("mistral", "mistral"),
    ("hugging", "huggingface"),
    ("ollama", "ollama"),
    ("openrouter", "openrouter"),
    ("groq", "groq"),
    ("together.xyz", "together"),
    ("together.ai", "together"),
    ("together ai", "together"),
    ("deepseek", "deepseek"),
    ("api.x.ai", "xai"),
    ("xai api", "xai"),
    # Alibaba Cloud (Qwen's publisher, DashScope); a local Qwen weight file names none of these
    ("alibaba", "alibaba"),
    ("dashscope", "alibaba"),
    ("aliyun", "alibaba"),
    ("openai", "openai"),
    ("gemini", "google"),
    ("googleapis", "google"),
    ("google", "google"),
)

# Hosted APIs that scans stored before review of #487 (m7, second review n-a) labelled ``local``: re-derived when read.
_SAAS_ONCE_LOCAL = frozenset({"google", "groq", "together", "openrouter", "deepseek", "xai", "alibaba"})

_FRAMEWORK_TYPES = frozenset({"ml_framework", "ai_framework", "framework"})
_MODEL_TYPES = frozenset(
    {"local_model_file", "local_model", "huggingface_model", "embedding_model", "model"}
)
_ARTIFACT_SUFFIXES = (".bin", ".safetensors", ".gguf", ".pt", ".pth", ".onnx")


def infer_aibom_provider(
    *,
    name: str = "",
    kind_or_type: str = "",
    location: str = "",
    publisher: str = "",
    extra: str = "",
) -> str:
    """Infer a concrete provider from inventory fields (never ``unknown``)."""
    text = " ".join(
        str(x) for x in (publisher, name, location, extra) if x
    ).lower()
    for needle, value in _CLOUD_NEEDLES:
        if needle in text:
            return value

    name_l = (name or "").lower()
    type_l = (kind_or_type or "").lower()

    if type_l in _FRAMEWORK_TYPES or "framework" in type_l:
        return "pypi"
    if (
        "credential" in name_l
        or "secret" in name_l
        or type_l in ("secret", "credential")
    ):
        return "credential"
    if (
        type_l in _MODEL_TYPES
        or type_l in ("dataset", "prompt", "prompt_asset")
        or any(name_l.endswith(sfx) for sfx in _ARTIFACT_SUFFIXES)
    ):
        return "local"
    return "local"


# AI BOM component types that are a serving surface, not a library: a hosted provider, or a self-hosted model server
# (Ollama on localhost, engine ``local_model_server``). Neither is an "unlicensed library" (#498 round 3 follow-up).
SERVICE_ASSET_TYPES = frozenset({"external_provider", "local_model_server", "self_hosted_model_server"})


#: a provider id in a reader's words (QA stg3 Q3-08: the PDF and the page printed "openai", "credential")
PROVIDER_LABELS = {
    "openai": "OpenAI", "anthropic": "Anthropic", "bedrock": "Amazon Bedrock", "vertex": "Google Vertex AI",
    "cohere": "Cohere", "mistral": "Mistral AI", "huggingface": "Hugging Face", "azure": "Azure OpenAI",
    "ollama": "Ollama (self-hosted)", "google": "Google", "groq": "Groq", "together": "Together AI",
    "openrouter": "OpenRouter", "deepseek": "DeepSeek", "xai": "xAI", "alibaba": "Alibaba Cloud", "pypi": "PyPI",
    "credential": "Not applicable (credential)", "local": "Local (in the repository)", "aws": "AWS",
}


def provider_label(provider: Any) -> str:
    text = str(provider or "").strip()
    return PROVIDER_LABELS.get(text.lower(), text) if text else "—"


def is_service_asset(component_type: Any) -> bool:
    return str(component_type or "").strip().lower() in SERVICE_ASSET_TYPES


def is_model_asset(asset: dict[str, Any]) -> bool:
    """A model row: a model component type, or a provider-served model the engine types ``external_provider`` with
    ``component_kind`` "model" (QA round 2, Q2-06). Weight files are ``local_model_file`` (models)."""
    kind = str(asset.get("component_kind") or asset.get("asset_kind") or "").lower()
    ctype = str(asset.get("component_type") or asset.get("asset_type") or "").lower()
    return kind == "model" or ctype in {"local_model_file", "local_model", "huggingface_model", "embedding_model",
                                         "self_hosted_model"}


def aibom_model_key(asset: dict[str, Any], provider: str) -> tuple:
    """One model row's identity, the one rule of the results card, the list row and the team tile: the engine's
    ``bom_ref`` (each model component of the CycloneDX file, so a weight file is keyed by its repository path and two
    same-named files in different folders are two models; QA stg3 Q3-04), else ``(provider, name)`` for a row stored
    without one."""
    ref = asset.get("bom_ref")
    if ref:
        return ("bom_ref", str(ref))
    return (provider, asset.get("component_name") or asset.get("title") or "Unknown")


#: a secret kind the engine stored as a row's name before it gave the provider (aibom secret_scan.SECRET_KINDS)
SECRET_KIND_PROVIDERS = {"aws_access_key_id": "aws", "openai_api_key": "openai", "anthropic_api_key": "anthropic",
                         "huggingface_token": "huggingface"}


def resolve_aibom_provider(asset: dict[str, Any]) -> str:
    """Return a concrete provider for a finding / scan_data row.

    Passes through already-concrete ``source``/``provider`` values; remaps empty
    or ``unknown`` using name/type/location.
    """
    stored = (
        asset.get("source")
        or asset.get("provider")
        or ""
    )
    stored_l = str(stored).strip().lower()
    if stored_l == "credential":
        # a key stored before the engine named its provider (QA stg4 q3 N5): an AWS access key is AWS's
        kind = str(asset.get("component_name") or asset.get("title") or "").strip().lower()
        if kind in SECRET_KIND_PROVIDERS:
            return SECRET_KIND_PROVIDERS[kind]
    if stored_l in KNOWN_PROVIDERS and stored_l != "local":
        return stored_l

    name = (
        asset.get("component_name")
        or asset.get("asset_name")
        or asset.get("title")
        or ""
    )
    kind_or_type = (
        asset.get("component_type")
        or asset.get("asset_type")
        or asset.get("kind")
        or ""
    )
    location = asset.get("location") or ""
    publisher = asset.get("publisher") or asset.get("framework") or ""
    snippet = asset.get("snippet") or ""
    inferred = infer_aibom_provider(
        name=str(name),
        kind_or_type=str(kind_or_type),
        location=str(location),
        publisher=str(publisher),
        extra=str(snippet),
    )
    if stored_l == "local" and inferred not in _SAAS_ONCE_LOCAL:
        # a stored ``local`` stands, except for the SaaS APIs the adapter labelled ``local`` before it knew them
        return "local"
    return inferred


def is_flagged_finding(row: Any) -> bool:
    """An AI BOM row with a flag raised on it: a finding to resolve, not inventory (QA round 3, N19). The engine's
    ``flag_codes`` (non-empty), else, for a row stored before it carried them, its compliance map: the adapter fills it
    only for a flagged row (``_legacy_compliance``: a clean inventory row has ``{}``)."""
    if not isinstance(row, dict):
        return False
    if "flag_codes" in row:
        return bool(row.get("flag_codes"))
    return bool(row.get("compliance_controls"))
