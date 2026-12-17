"""The repository root inside an extracted upload (QA staging round 4, q3 N1).

GitHub's "Download ZIP" (and ``git archive --prefix``, and most hand-made archives) wraps the whole repository in one
top-level folder: ``SmarterRouter-main/README.md``, ``SmarterRouter-main/requirements.txt``. A scan that starts at the
extraction directory sees no root file of the repository: the model card, ``requirements.txt`` and ``config.json``
at the repository root are one level down, so they are never read as root files, and every location carries the
folder's name (``SmarterRouter-main/src/app.py`` instead of ``src/app.py``). The same repository uploaded as a flat
archive scanned differently.

``hoist_single_root`` moves the content of that one folder up into the extraction directory, so the scan starts at the
real repository root and the extraction directory stays the one thing to delete afterwards. Stdlib only: the worker's
tests load this file by path.
"""
from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

#: archive litter that does not make a second top-level entry: macOS Finder's resource-fork folder and its folder
#: view settings
IGNORED_TOP_LEVEL = frozenset({"__MACOSX", ".DS_Store"})


#: a lone folder with one of these names and no repository marker is a source folder that was zipped on its own
#: (``src/``), not a repository wrapped by an archiver: it is kept, so locations keep ``src/`` (review 6235087631 of
#: #556, n2). A GitHub archive's folder is ``<repo>-<branch>`` and is always moved up.
SOURCE_DIR_NAMES = frozenset({"src", "lib", "app", "source", "sources", "code", "pkg", "packages"})
#: files or folders that mark a repository root
REPO_MARKERS = (
    ".git", ".gitignore", "readme", "license", "licence", "copying", "requirements", "pyproject.toml", "setup.py",
    "setup.cfg", "package.json", "go.mod", "cargo.toml", "pom.xml", "build.gradle", "dockerfile", "model_card.md",
    "modelcard.md", "config.json", "makefile",
)


def _looks_like_repo(folder: Path) -> bool:
    return any(child.name.lower().startswith(REPO_MARKERS) for child in folder.iterdir())


def single_root(directory: str | os.PathLike[str]) -> Path | None:
    """The one top-level folder of an extracted archive, or None.

    An archive has a single root when its top level holds exactly one entry that is a real folder (not a link) and
    no file, apart from the litter in ``IGNORED_TOP_LEVEL``. A lone source folder (``src/``) with no repository
    marker is not a wrapper (``SOURCE_DIR_NAMES``)."""
    entries = [e for e in Path(directory).iterdir() if e.name not in IGNORED_TOP_LEVEL]
    if len(entries) != 1:
        return None
    (only,) = entries
    if only.is_symlink() or not only.is_dir():
        return None
    if only.name.lower() in SOURCE_DIR_NAMES and not _looks_like_repo(only):
        return None
    return only


def hoist_single_root(directory: str | os.PathLike[str]) -> str | None:
    """Move the content of an archive's single top-level folder up into ``directory``.

    Returns the folder's name (the repository's name in a GitHub archive, ``SmarterRouter-main``), or None when the
    archive has no single root and nothing moved. The top-level litter (``__MACOSX``, ``.DS_Store``) is removed first,
    so the folder's own entries of those names move up whole; the folder is renamed to a fresh name first, so a child
    named like the folder (``repo/repo/...``) cannot collide with it."""
    only = single_root(directory)
    if only is None:
        return None
    for litter in IGNORED_TOP_LEVEL:
        path = Path(directory) / litter
        if path.is_symlink() or path.is_file():
            path.unlink()
        elif path.is_dir():
            shutil.rmtree(path)
    name = only.name
    parked = Path(tempfile.mkdtemp(prefix=".hoist-", dir=directory))
    parked.rmdir()
    only.rename(parked)
    for child in sorted(parked.iterdir()):
        shutil.move(str(child), str(Path(directory) / child.name))
    parked.rmdir()
    return name


def upload_stem(filename: str | None) -> str | None:
    """A stable name from an uploaded archive's file name (``qa4-q3-repo-flat.zip`` -> ``qa4-q3-repo-flat``): the
    name a flat upload's repository takes, never the random extraction directory's (review 6235087631, m1)."""
    if not filename:
        return None
    base = str(filename).replace("\\", "/").rsplit("/", 1)[-1]
    for suffix in (".zip", ".tar.gz", ".tgz", ".tar"):
        if base.lower().endswith(suffix):
            base = base[: -len(suffix)]
            break
    base = "".join(ch for ch in base if ch.isprintable()).strip()[:100]
    return base or None


def repo_name_of(url: str | None) -> str | None:
    """The repository's name from its clone URL (``https://github.com/o/SmarterRouter.git`` -> ``SmarterRouter``).
    Only the last path segment is kept: the URL may carry an access token, which never leaves this function."""
    if not url:
        return None
    path = str(url).split("?", 1)[0].split("#", 1)[0].rstrip("/")
    name = path.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
    if name.endswith(".git"):
        name = name[: -len(".git")]
    return name or None


__all__ = ["IGNORED_TOP_LEVEL", "REPO_MARKERS", "SOURCE_DIR_NAMES", "hoist_single_root", "repo_name_of", "single_root",
           "upload_stem"]
