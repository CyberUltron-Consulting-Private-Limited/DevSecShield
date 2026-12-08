"""Who supplies an SBOM component (NTIA "supplier name"): one rule for the served SBOM (``sbom_cyclonedx._supplier``),
the PDF's element table (``sbom_minimum_elements``) and the engine's verdicts (``aibom.sbom.compliance``, which keeps
the same ``REGISTRY_NAMES``; ``test_sbom_stg4_q2`` checks the two sets are equal). Standard library only.

NTIA, "The Minimum Elements For a Software Bill of Materials" (July 2021): the supplier is the entity that creates,
defines and identifies a component. A language registry (PyPI, npm, Maven Central, crates.io, RubyGems, NuGet,
Packagist, the Go proxy) only hosts packages others create: never a supplier. A distribution builds, patches and
versions its binary packages (``+deb12u2``, ``-r5``) and its security tracker is the authority for them: for a
``pkg:deb`` / ``pkg:apk`` / ``pkg:rpm`` package without a declared supplier, publisher or maintainer, the distribution
its purl names is the supplier (review 6235148256 of #559, ruling (a)). GitHub supplies its own Actions only.
"""
from __future__ import annotations

# language registries and the ecosystem labels earlier SBOMs used for them
REGISTRY_NAMES = frozenset({
    "pypi", "pypi.org", "npm", "npmjs", "maven", "maven central", "nuget", "crates.io", "cargo", "go", "golang",
    "rubygems", "gem", "hex", "packagist", "composer", "github",
})
# purl types whose namespace is the distribution that builds the package
DISTRO_TYPES = frozenset({"deb", "apk", "rpm", "alpm", "ebuild"})


def purl_type_and_namespace(purl: str) -> tuple[str, str]:
    """(type, first namespace segment) of a purl, lower case; ("", "") for anything else."""
    text = str(purl or "").strip()
    if not text.startswith("pkg:"):
        return "", ""
    body = text[4:].split("#", 1)[0].split("?", 1)[0].split("@", 1)[0]
    ptype, _, rest = body.partition("/")
    namespace = rest.split("/", 1)[0] if "/" in rest else ""
    return ptype.lower(), namespace.replace("%40", "@").lower()


def distro_supplier(purl: str) -> str | None:
    """The distribution that supplies a distro package (``pkg:deb/debian/openssl@...`` -> "debian")."""
    ptype, namespace = purl_type_and_namespace(purl)
    return namespace or None if ptype in DISTRO_TYPES else None


def counts_as_supplier(name: str, purl: str = "") -> bool:
    """``name`` names a supplier of the component with ``purl``: never a language registry, GitHub only for its own
    Actions."""
    text = str(name or "").strip().lower()
    if not text:
        return False
    if text == "github":
        ptype, namespace = purl_type_and_namespace(purl)
        return ptype == "github" and namespace in {"actions", "github"}
    return text not in REGISTRY_NAMES


__all__ = ["DISTRO_TYPES", "REGISTRY_NAMES", "counts_as_supplier", "distro_supplier", "purl_type_and_namespace"]
