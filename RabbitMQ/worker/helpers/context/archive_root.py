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


def single_root(directory: str | os.PathLike[str]) -> Path | None:
    """The one top-level folder of an extracted archive, or None.

    An archive has a single root when its top level holds exactly one entry that is a real folder (not a link) and
    no file, apart from the litter in ``IGNORED_TOP_LEVEL``."""
    entries = [e for e in Path(directory).iterdir() if e.name not in IGNORED_TOP_LEVEL]
    if len(entries) != 1:
        return None
    (only,) = entries
    if only.is_symlink() or not only.is_dir():
        return None
    return only


def hoist_single_root(directory: str | os.PathLike[str]) -> str | None:
    """Move the content of an archive's single top-level folder up into ``directory``.

    Returns the folder's name (the repository's name in a GitHub archive, ``SmarterRouter-main``), or None when the
    archive has no single root and nothing moved. The folder is renamed to a fresh name first, so a child named like
    the folder (``repo/repo/...``) cannot collide with it."""
    only = single_root(directory)
    if only is None:
        return None
    name = only.name
    parked = Path(tempfile.mkdtemp(prefix=".hoist-", dir=directory))
    parked.rmdir()
    only.rename(parked)
    for child in sorted(parked.iterdir()):
        shutil.move(str(child), str(Path(directory) / child.name))
    parked.rmdir()
    return name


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


__all__ = ["IGNORED_TOP_LEVEL", "hoist_single_root", "repo_name_of", "single_root"]
