"""Staging QA round 3, lane q2 (D4): the SBOM worker's fixes.

* N-Q2-4: a GitHub Action (or any package) used at a ref that is not a fixed version or a commit SHA (a branch such
  as ``release/v1``, a moving tag such as ``v4``) is an unverified match, never a confirmed finding; the advice is to
  pin it.
* N-Q2-5: PEP 621 ``[project] dependencies`` / ``optional-dependencies`` (and Poetry / PDM tables) are inventoried,
  ranges as ``requirements.txt`` ranges are (a guessed version carries its constraint).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

_WORKER = Path(__file__).resolve().parents[3]
if str(_WORKER) not in sys.path:
    sys.path.insert(0, str(_WORKER))


def _match(name: str, version: str, purl: str, vid: str = "GHSA-5xjx-3w67-w9x9", severity: str = "Critical") -> dict:
    return {
        "vulnerability": {"id": vid, "severity": severity, "fix": {"state": "fixed", "versions": ["1.14.3"]}},
        "artifact": {"name": name, "version": version, "purl": purl},
    }


@pytest.mark.parametrize(
    ("name", "version", "purl"),
    [
        ("pypa/gh-action-pypi-publish", "release/v1", "pkg:github/pypa/gh-action-pypi-publish@release%2Fv1"),
        ("actions/checkout", "v4", "pkg:github/actions/checkout@v4"),
        ("some/action", "main", "pkg:github/some/action@main"),
    ],
)
def test_unpinned_ref_is_unverified(name: str, version: str, purl: str) -> None:
    from helpers.tools.sca_sbom_agent.grype_findings import finding_rows

    (row,) = finding_rows({"matches": [_match(name, version, purl)]})
    assert row["version_guessed_from"].startswith(f"ref {version}"), row
    assert "unverified" in row["title"], row
    assert "commit SHA or a fixed version" in row["suggested_fix"], row
    assert row["dependency"] == f"{name}=={version}"


@pytest.mark.parametrize(
    ("name", "version", "purl"),
    [
        ("dangoslen/changelog-enforcer", "204e7d3ef26579f4cd0fd759c57032656fdf23c7",
         "pkg:github/dangoslen/changelog-enforcer@204e7d3ef26579f4cd0fd759c57032656fdf23c7"),
        ("actions/checkout", "v4.1.7", "pkg:github/actions/checkout@v4.1.7"),
        ("lodash", "4.17.4", "pkg:npm/lodash@4.17.4"),
        ("six", "1", "pkg:pypi/six@1"),
        # review 6185634361 M1: an OS or other package's version is its release, however it is spelled
        ("openssh-server", "1:9.2p1-2+deb12u2", "pkg:deb/debian/openssh-server@1:9.2p1-2%2Bdeb12u2?epoch=1"),
        ("openssh", "9.6_p1-r0", "pkg:apk/alpine/openssh@9.6_p1-r0?arch=x86_64"),
        ("tzdata", "2023c", "pkg:deb/debian/tzdata@2023c"),
        ("guava", "r09", "pkg:maven/com.google.guava/guava@r09"),
    ],
)
def test_fixed_versions_stay_confirmed(name: str, version: str, purl: str) -> None:
    from helpers.tools.sca_sbom_agent.grype_findings import finding_rows

    (row,) = finding_rows({"matches": [_match(name, version, purl)]})
    assert "version_guessed_from" not in row, row
    assert "unverified" not in row["title"]
    assert row["impact"] == "Critical"  # CVE-2024-6387 on a pinned distro package stays a confirmed Critical


_PYJWT_PYPROJECT = """
[project]
name = "PyJWT"
dependencies = ["typing_extensions>=4.0; python_version<'3.11'"]

[project.optional-dependencies]
crypto = ["cryptography>=3.4.0"]
docs = ["sphinx", "zope.interface==6.0"]
"""

_POETRY = """
[tool.poetry.dependencies]
python = "^3.10"
requests = "^2.28"
pinned = "1.2.3"
extra = { version = ">=0.5,<1", optional = true }

[tool.poetry.group.dev.dependencies]
pytest = "^8.0"
"""


def test_pep621_dependencies_inventoried(tmp_path: Path) -> None:
    from helpers.tools.sca_sbom_agent.pyproject_deps import pyproject_document

    (tmp_path / "pyproject.toml").write_text(_PYJWT_PYPROJECT)
    doc, constraints = pyproject_document(tmp_path)
    comps = {c["name"]: c for c in doc["components"]}
    assert set(comps) == {"typing-extensions", "cryptography", "sphinx", "zope-interface"}
    assert comps["cryptography"]["version"] == "3.4.0" and comps["cryptography"]["scope"] == "optional"
    assert constraints["pkg:pypi/cryptography@3.4.0"] == ">=3.4.0"
    assert constraints["pkg:pypi/typing-extensions@4.0"] == ">=4.0"
    assert "version" not in comps["sphinx"]  # no lower bound: no version, never a made-up one
    assert comps["zope-interface"]["version"] == "6.0" and "pkg:pypi/zope-interface@6.0" not in constraints
    root = doc["dependencies"][0]
    assert set(root["dependsOn"]) == {c["purl"] for c in doc["components"]}


def test_poetry_tables_inventoried(tmp_path: Path) -> None:
    from helpers.tools.sca_sbom_agent.pyproject_deps import pyproject_document

    (tmp_path / "pyproject.toml").write_text(_POETRY)
    doc, constraints = pyproject_document(tmp_path)
    comps = {c["name"]: c for c in doc["components"]}
    assert set(comps) == {"requests", "pinned", "extra", "pytest"}
    assert constraints["pkg:pypi/requests@2.28"] == "^2.28"
    assert comps["pinned"]["version"] == "1.2.3"
    assert comps["extra"]["scope"] == "optional" and comps["pytest"]["scope"] == "optional"


def test_pyproject_never_duplicates_another_source(tmp_path: Path) -> None:
    from helpers.tools.sca_sbom_agent.pyproject_deps import pyproject_document, pyproject_only

    (tmp_path / "pyproject.toml").write_text(_PYJWT_PYPROJECT)
    syft = {"components": [{"name": "cryptography", "version": "46.0.3", "purl": "pkg:pypi/cryptography@46.0.3"}]}
    doc, constraints = pyproject_only(pyproject_document(tmp_path), (syft, None))
    names = {c["name"] for c in doc["components"]}
    assert "cryptography" not in names and "typing-extensions" in names
    assert all("cryptography" not in k for k in constraints)


def test_assembled_sbom_marks_guessed_pyproject_versions(tmp_path: Path) -> None:
    from helpers.tools.sca_sbom_agent.merge_inventory import assemble_cyclonedx, merge_cdx_components, prefer_pinned
    from helpers.tools.sca_sbom_agent.pyproject_deps import pyproject_document

    (tmp_path / "pyproject.toml").write_text(_PYJWT_PYPROJECT)
    doc, constraints = pyproject_document(tmp_path)
    comps, constraints, _ = prefer_pinned(merge_cdx_components(doc), constraints)
    bom = assemble_cyclonedx(comps, source_docs=[doc], constraints=constraints, subject_name="pyjwt")
    crypto = next(c for c in bom["components"] if c["name"] == "cryptography")
    props = {p["name"]: p["value"] for p in crypto["properties"]}
    assert props["dss:version_source"] == "range_lower_bound" and props["dss:version_constraint"] == ">=3.4.0"
    root = next(d for d in bom["dependencies"] if d["ref"] == bom["metadata"]["component"]["bom-ref"])
    assert crypto["bom-ref"] in root["dependsOn"]


def test_code_cbom_subject_carries_commit_and_purl(tmp_path: Path) -> None:
    import subprocess

    from helpers.tools.sca_sbom_agent.merge_inventory import stamp_cbom_subject

    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "a.txt").write_text("x")
    subprocess.run(["git", "-C", str(tmp_path), "add", "a.txt"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                    "commit", "-q", "-m", "x"], check=True)
    sha = subprocess.run(["git", "-C", str(tmp_path), "rev-parse", "HEAD"], capture_output=True, text=True,
                         check=True).stdout.strip()
    run = {"cbom_json": {"metadata": {"component": {"type": "application", "name": "age"}}}}
    stamp_cbom_subject(run, "https://user:secret@github.com/FiloSottile/age.git", "main", tmp_path)
    comp = run["cbom_json"]["metadata"]["component"]
    assert comp["name"] == "FiloSottile/age" and comp["version"] == sha
    assert comp["purl"] == f"pkg:github/FiloSottile/age@{sha}"
    assert "secret" not in str(comp)


def test_one_row_per_pyproject_package(tmp_path: Path) -> None:
    """Review 6185634361 m1: one component per package, its constraints merged, a pin preferred."""
    from helpers.tools.sca_sbom_agent.pyproject_deps import pyproject_document

    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "x"\ndependencies = ["cryptography>=3.4", "Requests==2.31.0"]\n'
        '[project.optional-dependencies]\ndev = ["cryptography>=41.0.0", "requests"]\n')
    doc, constraints = pyproject_document(tmp_path)
    comps = {c["name"]: c for c in doc["components"]}
    assert sorted(comps) == ["cryptography", "requests"] and len(doc["components"]) == 2
    assert comps["cryptography"]["version"] == "41.0.0" and "scope" not in comps["cryptography"]
    assert constraints["pkg:pypi/cryptography@41.0.0"] == ">=3.4,>=41.0.0"
    assert comps["requests"]["version"] == "2.31.0" and "pkg:pypi/requests@2.31.0" not in constraints


def test_pyproject_under_tests_or_fixtures_is_skipped(tmp_path: Path) -> None:
    """Review 6185634361 m4: a fixture project's pins are not the subject's dependencies."""
    from helpers.tools.sca_sbom_agent.pyproject_deps import pyproject_document

    for sub in ("tests/fixtures/app", "examples/demo", "docs"):
        (tmp_path / sub).mkdir(parents=True)
        (tmp_path / sub / "pyproject.toml").write_text('[tool.poetry.dependencies]\ndjango = "1.11.0"\n')
    assert pyproject_document(tmp_path) == (None, {})
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\ndependencies = ["flask==3.0.0"]\n')
    doc, _ = pyproject_document(tmp_path)
    assert [c["name"] for c in doc["components"]] == ["flask"]
