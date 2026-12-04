"""``pyproject.toml`` dependencies as a CycloneDX source document (staging QA round 3, N-Q2-5).

Syft 1.57 and cdxgen inventory ``requirements*.txt`` and the lock files, but not the PEP 621 ``[project]
dependencies`` / ``[project.optional-dependencies]`` tables, nor Poetry's ``[tool.poetry.*dependencies]`` or PDM's
``[tool.pdm.dev-dependencies]``: pyjwt's ``cryptography`` and ``typing_extensions`` were missing from its SBOM.

Each requirement becomes a ``pkg:pypi`` component. A version is stated the way ``requirements.txt`` ranges are:
``==X`` pins X; a range with a lower bound (``>=X``, ``~=X``, Poetry ``^X`` / ``~X``) gives X as a guessed version
(``dss:version_source=range_lower_bound`` and the constraint, so its findings read "unverified version"); a
requirement with no lower bound has no version. Optional and development groups are ``scope: optional``. The
project's own requirements are the subject's direct dependencies.

Offline, standard library only (``tomllib``).
"""
from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Any

from helpers.tools.sca_sbom_agent.pip_lock import normalize

_SKIP_DIRS = frozenset({".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", "site-packages",
                        # a project under a test, fixture, example or docs folder is no dependency of the subject
                        # (review 6185634361 m4)
                        "test", "tests", "testing", "fixture", "fixtures", "testdata", "example", "examples",
                        "docs", "doc"})
_MAX_BYTES = 1024 * 1024
_MAX_FILES = 32
_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:\(([^)]*)\)|([^;@]*))?\s*(?:@[^;]*)?(?:;.*)?$")
_EXACT = re.compile(r"^===?\s*([0-9][0-9A-Za-z.+!_-]*)$")
_LOWER = re.compile(r"^(?:>=|~=|\^|~(?!=))\s*([0-9][0-9A-Za-z.+!_-]*)$")
_POETRY_EXACT = re.compile(r"^[0-9][0-9A-Za-z.+!_-]*$")


def version_of(spec: str) -> tuple[str | None, str | None]:
    """``(version, constraint)``: ``("1.2", None)`` for a pin, ``("1.2", ">=1.2,<2")`` for a guessed lower bound,
    ``(None, spec)`` for a range without one, ``(None, None)`` for no specifier."""
    spec = (spec or "").strip().replace(" ", "")
    if not spec or spec == "*":
        return None, None
    if _POETRY_EXACT.match(spec):  # Poetry "1.2.3" is an exact pin
        return spec, None
    parts = [p for p in spec.split(",") if p]
    if len(parts) == 1:
        m = _EXACT.match(parts[0])
        if m and not m.group(1).endswith(".*"):
            return m.group(1), None
    for part in parts:
        m = _LOWER.match(part)
        if m:
            return m.group(1), spec
    return None, spec


def _parse(req: str) -> tuple[str, str] | None:
    m = _REQ.match(req or "")
    if not m:
        return None
    return m.group(1), (m.group(2) or m.group(3) or "").strip()


def _poetry_spec(value: Any) -> tuple[str, bool]:
    if isinstance(value, str):
        return value, False
    if isinstance(value, dict):
        return str(value.get("version") or ""), bool(value.get("optional"))
    return "", False  # a list of per-platform specs: the name only


def requirements(text: str) -> list[dict[str, Any]]:
    """``[{name, spec, optional}]`` from one ``pyproject.toml`` (an unreadable file gives none)."""
    try:
        doc = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError):
        return []
    out: list[dict[str, Any]] = []

    def add(req: Any, optional: bool) -> None:
        parsed = _parse(str(req)) if isinstance(req, str) else None
        if parsed:
            out.append({"name": parsed[0], "spec": parsed[1], "optional": optional})

    project = doc.get("project") if isinstance(doc.get("project"), dict) else {}
    for req in project.get("dependencies") or []:
        add(req, False)
    for reqs in (project.get("optional-dependencies") or {}).values():
        for req in reqs if isinstance(reqs, list) else []:
            add(req, True)
    tool = doc.get("tool") if isinstance(doc.get("tool"), dict) else {}
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    tables: list[tuple[Any, bool]] = [(poetry.get("dependencies"), False), (poetry.get("dev-dependencies"), True)]
    for group in (poetry.get("group") or {}).values():
        if isinstance(group, dict):
            tables.append((group.get("dependencies"), True))
    for table, optional in tables:
        for name, value in (table or {}).items() if isinstance(table, dict) else ():
            if str(name).lower() == "python":
                continue
            spec, opt = _poetry_spec(value)
            out.append({"name": str(name), "spec": spec, "optional": optional or opt})
    pdm = tool.get("pdm") if isinstance(tool.get("pdm"), dict) else {}
    for reqs in (pdm.get("dev-dependencies") or {}).values():
        for req in reqs if isinstance(reqs, list) else []:
            add(req, True)
    return out


def find_pyprojects(directory: Path | str) -> list[Path]:
    root = Path(directory)
    found: list[Path] = []
    for here, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
        if "pyproject.toml" in files:
            path = Path(here) / "pyproject.toml"
            try:
                if path.is_symlink() or path.stat().st_size > _MAX_BYTES:
                    continue
            except OSError:
                continue
            found.append(path)
            if len(found) >= _MAX_FILES:
                break
    return found


def _release_key(version: str) -> tuple:
    parts = re.findall(r"\d+", version or "")
    return tuple(int(x) for x in parts[:6])


def _better(new: dict[str, Any], old: dict[str, Any]) -> bool:
    """Which of two specs of one package gives its version: an exact pin over a range, a version over none, between
    two ranges the higher lower bound (an install satisfies both), then a required spec over an optional one. The
    package is required when any spec is (review 6185634361 m1)."""
    def rank(x: dict[str, Any]) -> tuple:
        return (x["pinned"], x["version"] is not None, _release_key(x["version"] or ""), not x["optional"])
    return rank(new) > rank(old)


def pyproject_document(directory: Path | str) -> tuple[dict[str, Any] | None, dict[str, str]]:
    """``(CycloneDX-shaped source document or None, {purl: constraint} of the guessed versions)``.

    One component per package (normalised name): its specs in every table and file are merged, the winning one
    (``_better``) gives the version and every constraint is kept, so ``cryptography>=3.4`` and ``>=41.0.0`` are one
    row at 41.0.0 (range ``>=3.4,>=41.0.0``), never two; a package pinned anywhere is that pin."""
    root_dir = Path(directory)
    root_ref = "urn:dss:pyproject-root"
    best: dict[str, dict[str, Any]] = {}
    for path in find_pyprojects(root_dir):
        rel = "/" + path.relative_to(root_dir).as_posix()
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for req in requirements(text):
            name = normalize(req["name"])
            version, constraint = version_of(req["spec"])
            spec = {"version": version, "pinned": bool(version and not constraint), "optional": req["optional"],
                    "constraints": [constraint] if constraint else [], "locations": [rel]}
            cur = best.get(name)
            if cur is None:
                best[name] = spec
                continue
            merged = dict(spec) if _better(spec, cur) else dict(cur)
            merged["optional"] = cur["optional"] and spec["optional"]  # required anywhere: required
            merged["constraints"] = list(dict.fromkeys([*cur["constraints"], *spec["constraints"]]))
            merged["locations"] = list(dict.fromkeys([*cur["locations"], *spec["locations"]]))
            best[name] = merged
    if not best:
        return None, {}
    comps: list[dict[str, Any]] = []
    constraints: dict[str, str] = {}
    for name, spec in best.items():
        version = spec["version"]
        purl = f"pkg:pypi/{name}@{version}" if version else f"pkg:pypi/{name}"
        comp: dict[str, Any] = {"type": "library", "bom-ref": purl, "name": name, "purl": purl,
                                "properties": [{"name": "dss:version_source", "value": "pyproject"}],
                                "evidence": {"occurrences": [{"location": loc} for loc in spec["locations"]]}}
        if version:
            comp["version"] = version
        if spec["optional"]:
            comp["scope"] = "optional"
        if version and not spec["pinned"] and spec["constraints"]:
            constraints[purl] = ",".join(spec["constraints"])
        comps.append(comp)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {"component": {"type": "application", "name": "pyproject", "bom-ref": root_ref}},
        "components": comps,
        "dependencies": [{"ref": root_ref, "dependsOn": [c["purl"] for c in comps]}],
    }, constraints


def pyproject_only(
    found: tuple[dict[str, Any] | None, dict[str, str]], others: tuple[dict[str, Any] | None, ...]
) -> tuple[dict[str, Any] | None, dict[str, str]]:
    """The pyproject components no other source inventoried (by PyPI name): a package Syft or a lock already lists
    keeps that source's version, never a second row."""
    doc, constraints = found
    if doc is None:
        return None, {}
    have = {normalize(str(c.get("name") or "")) for d in others if isinstance(d, dict)
            for c in d.get("components") or [] if isinstance(c, dict)
            and str(c.get("purl") or "").startswith("pkg:pypi/")}
    comps = [c for c in doc["components"] if c["name"] not in have]
    if not comps:
        return None, {}
    keep = {c["purl"] for c in comps}
    doc = {**doc, "components": comps,
           "dependencies": [{"ref": d["ref"], "dependsOn": [r for r in d["dependsOn"] if r in keep]}
                            for d in doc["dependencies"]]}
    return doc, {k: v for k, v in constraints.items() if k in keep}


__all__ = ["find_pyprojects", "pyproject_document", "pyproject_only", "requirements", "version_of"]
