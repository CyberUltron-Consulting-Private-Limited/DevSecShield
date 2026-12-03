"""Scanner package. Importing it self-registers every scanner. Adding a scanner
(or a scan level) is one module here — no special-casing (decision D4). The
pipeline runs scanners with ``scanner.level <= requested level``.
"""

from aibom.scan.scanners import (  # noqa: F401
    cloud_iac_scan,
    code_import_scan,
    docker_scan,
    licence_coverage,
    live_cloud_scan,
    model_considerations,
    model_file_scan,
    model_graph_link,
    model_ref_scan,
    model_repo,
    net_env_scan,
    requirements,
    secret_scan,
    service_merge,
    unnamed_models,
)

__all__ = [
    "requirements",
    "code_import_scan",
    "model_repo",
    "model_file_scan",
    "model_ref_scan",
    "model_graph_link",
    "model_considerations",
    "licence_coverage",
    "unnamed_models",
    "secret_scan",
    "docker_scan",
    "net_env_scan",
    "cloud_iac_scan",
    "live_cloud_scan",
    "secret_scan",
    "service_merge",
]
