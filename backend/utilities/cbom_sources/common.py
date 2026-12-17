"""Shared helpers for CBOM Sources: clock, ids, logging, audit, string hygiene."""
from __future__ import annotations

import datetime as _dt
import hashlib
import re
import secrets
import sys
from typing import Any, Iterable

from rich.console import Console
from sqlmodel import Session

from backend.new_models import CbomCollectionAuditEvent
from backend.utilities.build_info import (DIRTY, UNKNOWN, build_version, current_client_request_id,
                                          current_request_id, short_build, utc_timestamp)

console = Console()

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
_NUL = "\x00"
SOURCE_NAME_MAX = 64
SOURCE_NAME_ERROR = ("use 1-64 letters (any script: Latin, Devanagari, Tamil ...), digits, spaces, dots, dashes or "
                     "underscores, starting with a letter or digit")
SOURCE_NAME_MARKS = 4  # combining marks on one base character (PR #558 review M3: no Zalgo stacks)
_NAME_PUNCT = frozenset(" ._-")
_JOINERS = frozenset("\u200c\u200d")  # ZWNJ / ZWJ: Indic half forms, chillus, Persian ZWNJ need them
# Unicode Default_Ignorable_Code_Point (DerivedCoreProperties.txt): characters that render as nothing (variation
# selectors, the combining grapheme joiner, Hangul fillers, Khmer inherent vowels, tags, bidi controls ...). The
# frontend (sourceName.ts) holds the same ranges; contracts/cbom/source_names.json pins both (PR #558 review M3)
_DEFAULT_IGNORABLE = ((0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
                      (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
                      (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8), (0x1BCA0, 0x1BCA3),
                      (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF))
# the scripts whose spelling uses ZWJ / ZWNJ (Arabic, Syriac, Thaana, NKo, the Indic and Brahmic scripts, Tibetan,
# Myanmar, Khmer, Mongolian, Javanese ...): a joiner stands only between two letters or marks of these
_JOINER_SCRIPTS = ((0x0600, 0x07FF), (0x0860, 0x08FF), (0x0900, 0x0DFF), (0x0F00, 0x0FFF), (0x1000, 0x109F),
                   (0x1780, 0x18AF), (0x1CD0, 0x1CFF), (0xA8E0, 0xA8FF), (0xA980, 0xA9DF), (0xAA60, 0xAA7F),
                   (0xFB50, 0xFDFF), (0xFE70, 0xFEFE), (0x10A00, 0x10A5F), (0x11000, 0x1147F))


def _in(ranges: tuple[tuple[int, int], ...], ch: str) -> bool:
    code = ord(ch)
    return any(lo <= code <= hi for lo, hi in ranges)


def source_name(value: str) -> str | None:
    """A CBOM Sources source's name, NFC-composed, or None when it is not one (staging QA round 4 R3-08: a name in an
    Indian script such as "भुगतान-கட்டண" was refused). Letters of any script, with the safety of ``NAME_RE``:

    * 1-64 characters, and its lower-case form (``name_lower``, VARCHAR(64)) at most 64 too ("İ" lowers to two);
    * the first a letter or a decimal digit; the others letters, combining marks (at most 4 on one base), decimal
      digits, space, dot, dash or underscore;
    * no default-ignorable character (variation selectors, fillers, bidi controls ...: a name never looks like another
      or like nothing), except ZWJ / ZWNJ between two letters or marks of a script that spells with them;
    * at least one visible letter or digit.

    So a name is safe in a log line, a CSV cell, a PDF and a header value, and two names that look the same differ in
    a visible character (a homoglyph from another script is not checked). ``contracts/cbom/source_names.json`` holds
    the cases the frontend's ``sourceName.ts`` must decide the same way (PR #558 review M2 / M3)."""
    import unicodedata

    if not isinstance(value, str):
        return None
    text = unicodedata.normalize("NFC", value)
    if not 1 <= len(text) <= SOURCE_NAME_MAX or len(text.lower()) > SOURCE_NAME_MAX:
        return None
    cats = [unicodedata.category(ch) for ch in text]
    visible = marks = 0
    for i, ch in enumerate(text):
        cat = cats[i]
        if ch in _JOINERS:
            if not (0 < i < len(text) - 1 and cats[i - 1][0] in "LM" and cats[i + 1][0] in "LM"
                    and _in(_JOINER_SCRIPTS, text[i - 1]) and _in(_JOINER_SCRIPTS, text[i + 1])):
                return None
            continue
        if _in(_DEFAULT_IGNORABLE, ch):
            return None
        if i == 0:
            ok = cat[0] == "L" or cat == "Nd"
        else:
            ok = cat[0] in ("L", "M") or cat == "Nd" or ch in _NAME_PUNCT
        if not ok:
            return None
        marks = marks + 1 if cat[0] == "M" else 0
        if marks > SOURCE_NAME_MARKS:
            return None
        visible += cat[0] == "L" or cat == "Nd"
    return text if visible else None


# A coverage row that does not mark a scope as unread: the asset is listed and described, and only a fact added to it
# could not be read (an ACM certificate's body for its SHA-256 thumbprint).  It is shown as a note, never a gap: not in
# a target's partial outcome (``aws_collect._GapTally``), the job's "read, with errors" badge (``inventory.job_reads``)
# or a Q0 coverage-gap scope item (``qgrade.coverage_kind``), review 6058574998 F3.
ENRICHMENT_ONLY = "enrichment_only"


def enrichment_only(facts: Any) -> bool:
    return isinstance(facts, dict) and bool(facts.get(ENRICHMENT_ONLY))


def utcnow() -> _dt.datetime:
    """Naive UTC, matching the ``DateTime`` columns (which carry no time zone)."""
    return _dt.datetime.now(_dt.timezone.utc).replace(tzinfo=None)


def naive_utc(moment: _dt.datetime | None) -> _dt.datetime | None:
    if moment is None:
        return None
    if moment.tzinfo is not None:
        return moment.astimezone(_dt.timezone.utc).replace(tzinfo=None)
    return moment


def iso_z(moment: _dt.datetime | None) -> str | None:
    """Serialise a stored (naive UTC) or aware time as ISO-8601 with a trailing Z."""
    value = naive_utc(moment)
    if value is None:
        return None
    return value.replace(microsecond=0).isoformat() + "Z"


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def engine_version() -> str:
    """The API build that classifies node facts, recorded on each run (``engine_version``, 32 characters): the
    12-character commit the image was built from (``DSS_BUILD_SHA``, backend/utilities/build_info.py), else its
    version string (``DSS_BUILD_VERSION``; "-dirty" for a tree with changes), else "unknown"."""
    short = short_build()
    if short:
        return short
    version = build_version()
    if version == UNKNOWN:
        return UNKNOWN
    if len(version) > 32 and version.endswith(DIRTY):  # cut the version, never build_images.sh's dirty-tree marker
        return version[:32 - len(DIRTY)] + DIRTY
    return version[:32]


def new_token(prefix: str, nbytes: int = 32) -> str:
    return f"{prefix}{secrets.token_urlsafe(nbytes)}"


def new_ref() -> str:
    """Short id put in a generic 500 body and in the matching server log line."""
    return secrets.token_hex(4)


def clean_text(value: Any, limit: int) -> str | None:
    """Strip NUL bytes (Postgres rejects them) and truncate to the column length."""
    if value is None:
        return None
    text = str(value).replace(_NUL, "").strip()
    return text[:limit] if text else None


FRAMES_CAP = 20  # frames per line: the innermost ones (where it went wrong), "…" first when cut


def _frame_path(filename: str) -> str:
    """A frame's file, short and stable: repo-relative under backend/ (or scan_node/), the package path under
    site-packages, else the file name."""
    path = filename.replace("\\", "/")
    for marker in ("/site-packages/", "/dist-packages/"):
        if marker in path:
            return path.rsplit(marker, 1)[1]
    for root in ("/backend/", "/scan_node/"):
        if root in path:
            return root.strip("/") + "/" + path.rsplit(root, 1)[1]
    return path.rsplit("/", 1)[-1]


def frames(exc: BaseException | None) -> str | None:
    """CB-31 (X3, R4 OBS-7): an exception's traceback as ``file:line:function`` frames, outermost first, joined by
    commas.  Never the exception's message and never a frame's locals: either can hold a secret.  The root cause of a
    500 can be found from its ref's log line without them."""
    import traceback

    tb = exc.__traceback__ if exc is not None else None
    if tb is None:
        return None
    listed = [f"{_frame_path(f.filename)}:{f.lineno}:{f.name}" for f in traceback.extract_tb(tb)]
    listed = [text.replace(" ", "_").replace(",", "_") for text in listed]
    if len(listed) > FRAMES_CAP:
        listed = ["…"] + listed[-FRAMES_CAP:]
    return ",".join(listed) or None


def log(action: str, **fields: Any) -> None:
    """One greppable line per state change.  Only ids, enums and numbers belong in ``fields``.  The line starts with
    an ISO UTC timestamp and, inside a request, ends with that request's ``request_id`` (the X-ZS-Request-Id the
    response carries) and, when the caller sent a well-formed one, its ``client_request_id``."""
    if "ref" in fields and "frames" not in fields:  # a ref'd failure logged while its exception is handled (X3)
        fields["frames"] = frames(sys.exc_info()[1])
    parts = [utc_timestamp(), f"cbom sources {action}"]
    for key, value in fields.items():
        if value is None:
            continue
        parts.append(f"{key}={value}")
    request_id = current_request_id()
    if request_id and "request_id" not in fields:
        parts.append(f"request_id={request_id}")
        client_id = current_client_request_id()  # the caller's own id, only when well formed (build_info)
        if client_id:
            parts.append(f"client_request_id={client_id}")
    try:
        console.print(" ".join(parts), markup=False, highlight=False, soft_wrap=True)
    except Exception:  # logging must never fail a request
        pass


def log_failure(what: str, ref: str, exc: BaseException, **fields: Any) -> None:
    log(f"{what} FAILED", ref=ref, error=type(exc).__name__, frames=frames(exc), **fields)


def audit(
    session: Session,
    *,
    team_id: int,
    actor_type: str,
    actor_id: int | None,
    action: str,
    object_type: str,
    object_id: int | None,
    changed_fields: Iterable[str] = (),
) -> None:
    """Add an audit row to the caller's transaction (field names only, never values).  A change made with a CBOM API
    key is marked as a machine call: ``actor_type="api_key"``, ``actor_id`` = the key's id (its row names its
    creator)."""
    if actor_type == "user":
        from backend.utilities.cbom_sources.api_keys import active_key_id  # api_keys imports this module
        key_id = active_key_id()
        if key_id is not None:
            actor_type, actor_id = "api_key", key_id
    session.add(
        CbomCollectionAuditEvent(
            team_id=team_id,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action[:48],
            object_type=object_type[:24],
            object_id=object_id,
            changed_fields=sorted({str(f)[:64] for f in changed_fields}),
        )
    )


def quote_sh(value: str) -> str:
    """POSIX single-quote a value for a shell command shown to the customer."""
    return "'" + value.replace("'", "'\"'\"'") + "'"
