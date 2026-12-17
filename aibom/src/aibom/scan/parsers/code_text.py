"""Source text with comments and string literals masked, offsets preserved.

The SDK-client detection (``net_env_scan``) must match code, never prose:
``# client = OpenAI()`` in a comment, or ``"OpenAI("`` inside a string, is not a
call (review 6037909737 of #498, M1). :func:`mask` returns two copies of the text
in which every masked character is a space (newlines kept), so a match offset in
either copy is the same offset in the original:

* ``code``: comments blanked, string literals kept (an import such as
  ``from 'openai'`` is a string in JavaScript);
* ``bare``: comments and the contents of string literals blanked (the quotes are
  kept), for matching calls and reading their arguments.

A small hand-written scanner, not a parser: Python (``#``, single, double and
triple quotes), JavaScript / TypeScript (``//``, ``/* */``, quotes and template
literals) and ``#`` comments for configuration files. Deterministic, stdlib only.
"""

from __future__ import annotations

import re

_JS = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})


def language_of(source: str) -> str:
    """``js`` for a JavaScript / TypeScript file, else ``py`` (``#`` comments)."""
    dot = source.rfind(".")
    return "js" if dot >= 0 and source[dot:].lower() in _JS else "py"


def _blank(chars: list[str], start: int, end: int) -> None:
    for k in range(start, end):
        if chars[k] != "\n":
            chars[k] = " "


def mask(text: str, lang: str = "py") -> tuple[str, str]:
    """``(code, bare)``: comments blanked; comments and string contents blanked."""
    n = len(text)
    code = list(text)
    bare = list(text)
    i = 0
    while i < n:
        c = text[i]
        if (lang == "py" and c == "#") or (lang == "js" and text.startswith("//", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
            _blank(code, i, j)
            _blank(bare, i, j)
            i = j
            continue
        if lang == "js" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            _blank(code, i, j)
            _blank(bare, i, j)
            i = j
            continue
        if c in "'\"" or (lang == "js" and c == "`"):
            quote = c * 3 if lang == "py" and text.startswith(c * 3, i) else c
            j = i + len(quote)
            closed = False
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text.startswith(quote, j):
                    closed = True
                    break
                if len(quote) == 1 and quote != "`" and text[j] == "\n":
                    break  # an unterminated one-line string ends at the line
                j += 1
            j = min(j, n)
            _blank(bare, i + len(quote), j)
            i = j + (len(quote) if closed else 0)
            continue
        i += 1
    return "".join(code), "".join(bare)


def call_arguments(bare: str, open_paren: int, limit: int = 20000) -> str | None:
    """The text between the parenthesis at ``open_paren`` and its balanced closing
    parenthesis in ``bare`` text, or None when it does not close within ``limit``
    characters (the arguments cannot be read)."""
    if open_paren >= len(bare) or bare[open_paren] != "(":
        return None
    depth = 0
    end = min(len(bare), open_paren + limit)
    for k in range(open_paren, end):
        ch = bare[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return bare[open_paren + 1 : k] if ch == ")" else None
    return None


__all__ = ["call_arguments", "language_of", "mask"]


# ---- call-site snippets (review 6108008689 of #498, B1b) ---------------------------
#: what a masked string literal reads as in a snippet
MASKED = "…"
_SNIPPET_KEY = re.compile(r"[A-Za-z_][\w.-]{0,31}")
#: a call whose first argument is a setting's NAME (``os.getenv("MODEL")``)
_SETTING_GETTER = re.compile(
    r"(?:\bgetenv|\benviron\.get|\.get|\bconfig|\benv|\bsettings?)\s*\($",
    re.IGNORECASE,
)
#: the prefixes of well-known credential formats: never a name
_TOKEN_SHAPE = re.compile(
    r"sk-|[spr]k_(?:live|test)_|gh[pousr]_|github_pat_|glpat-|hf_[A-Za-z0-9]{16}"
    r"|xox[abprs]-|AIza|AKIA|ASIA[A-Z0-9]{8}|eyJ"
)
#: a replacement field that is a plain name: ``{v}``, ``${cfg.model}``
_TEMPLATE_FIELD = re.compile(r"\$?\{\s*[A-Za-z_$][\w.$]*\s*\}")
#: static text of a template short enough to be no credential (``gpt-``)
_TEMPLATE_TEXT = re.compile(r"[A-Za-z0-9._:/-]{1,6}")
_FSTRING_PREFIX = re.compile(r"(?<![A-Za-z0-9_])(?:[fF][rR]?|[rR][fF])$")
_SNIPPET_QUOTES = "'\"`"
#: what may come right before a JavaScript regex literal ``/…/flags`` (anywhere
#: else a ``/`` divides; Python has no ``/`` after these, review 6114092591 m3):
#: an operator, ``=>`` included, or an opening bracket (review 6127363316 m1)
_REGEX_AFTER = "(,=:?[!&|{};+-*%<>~^"
_REGEX_FLAGS = re.compile(r"[a-z]*")
#: a keyword an expression follows: a ``/`` after it opens a regex (``.in`` is a
#: property, ``index`` a name)
_RETURN_END = re.compile(
    r"(?<![\w$.])(?:return|typeof|void|in|of|case|yield|await|delete|throw)$"
)
#: a run of token characters long enough to carry a credential (review 6114092591, m3)
_LONG_RUN = re.compile(r"[A-Za-z0-9_-]{16,}")
#: a run of token characters: one of 8 to 15 is checked for a key's marks only
#: (a hex key, a credential prefix, a long number; review 6130024346 m1, n1, n2)
_TOKEN_RUN = re.compile(r"[A-Za-z0-9_-]{8,}")
_LONG_NUMBER = re.compile(r"\d{12,}")
#: one ``_`` / ``-`` separated part of a plain identifier (review 6127363316 m3):
#: camelCase words and acronyms (``ModelForCausalLM``, ``getHTTPResponse``), a word
#: ending in a short number when a capitalised word follows (``Seq2SeqLM``,
#: ``Qwen2For``, ``T5For``, ``Wav2Vec2For``, ``GPT2LMHead``), a few digits at the
#: end (``LLAMA3``); an upper- or lower-case word with a few digits (``OPENAI``,
#: ``v2``), a lower-case one with a digit and a letter (``gpt4o``); a number of 4
#: digits at most (``2024``, ``07``); a short number with a unit (``4o``, ``70B``);
#: a date (``20241022``). Digits that a lower-case letter follows inside a word are
#: no name (random keys read so). Atomic and possessive: no backtracking blow-up.
_PLAIN_PART = re.compile(
    r"(?>(?:[A-Z]?[a-z]{2,}|[A-Z]{2,4}(?=[A-Z][a-z]|\d|\Z)|[A-Z](?=\d))"
    r"(?:\d{1,3}(?=[A-Z][a-z]{2,}|[A-Z]{2,4}[A-Z][a-z])|\d[a-z](?=[A-Z][a-z]{2,}))?)*+"
    r"[A-Z]{0,4}\d{0,3}"
    r"|[A-Z]+\d{0,3}|[a-z]+(?:\d{0,3}|\d[a-z])|[A-Za-z]?\d{0,4}|\d{1,3}[A-Za-z]{1,2}|(?:19|20)\d{6}"
)
#: 8 or more hex digits in a row: with both a digit and a letter, a key or a
#: digest, never a name
_HEX_SPAN = re.compile(r"[0-9a-fA-F]{8,}")
_PART_SEP = re.compile(r"[_-]")
#: three or more ``-`` groups of 4+ characters (``nowa-cxph-gehy-cpzd``, a licence
#: or product key) or a UUID: a key, never a name (review 6130024346 M1)
_GROUPED_KEY = re.compile(r"[A-Za-z0-9]{4,}(?:-[A-Za-z0-9]{4,}){2,}")
_UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
#: a single-case letter part this long without a ``_`` is a name only when it reads
#: like words (``INTERNATIONALIZATION``, ``azureopenaideployment``); random letters
#: have few vowels, long consonant runs or many rare letters (review 6130024346 m2)
_LONG_LETTERS = re.compile(r"(?:[a-z]{16,}|[A-Z]{16,})\d{0,3}")
_CONSONANT_RUN = re.compile(r"[^aeiouy\d]{5,}", re.IGNORECASE)
_RARE_LETTERS = frozenset("jqxzvkwf")
#: a version dot inside a model id (``Llama-3.1-8B``, ``Qwen2.5``): no name separator
_VERSION_DOT = re.compile(r"(?<=\d)\.(?=\d)")
#: a part of 8 or more characters of a dotted setting name (``llm.default_model``,
#: ``models.chat-primary``, ``openai.apiKey``, ``LLM.MODEL_NAME``,
#: ``models.AutoModelForCausalLM``, ``hf.Llama-3.1-8B-Instruct``): one case per
#: ``_`` / ``-`` piece, or camelCase; a random piece of a key that a ``.``
#: splits reads otherwise (review 6127363316 m2)
_DOT_PIECE = r"(?:[A-Z][a-z]{2,}|[a-z]{2,}|[A-Z]{2,}|\d{1,4}[A-Za-z]?)"
_DOTTED_PART = re.compile(
    r"[a-z][a-z0-9]*(?:[_-][a-z0-9]+)*|[A-Z][A-Z0-9]*(?:[_-][A-Z0-9]+)*"
    r"|(?:[a-z]{2,}\d{0,3}[a-z]?|[A-Z][a-z]{2,}\d{0,3})(?:[A-Z][a-z]{2,}\d{0,3})*"
    r"(?:[A-Z]{1,4}\d{0,3})?"
    rf"|{_DOT_PIECE}(?:[_-]{_DOT_PIECE})+"
)


def _literal_end(text: str, start: int, template: bool = False) -> tuple[int, int, int]:
    """``(body start, body end, literal end)`` of the string literal whose opening
    quote is at ``start``; an unterminated literal runs to the end of the text. In
    a ``template`` (an f-string, a JavaScript template literal) a quote inside a
    replacement field does not end it (``f"{pick("x")}"`` is one literal)."""
    q = text[start]
    quote = q * 3 if q != "`" and text.startswith(q * 3, start) else q
    j = start + len(quote)
    n = len(text)
    depth = 0
    while j < n:
        ch = text[j]
        if ch == "\\":
            j += 2
            continue
        if template and ch == "{":
            if q != "`" and depth == 0 and text.startswith("{{", j):
                j += 2
                continue
            if q != "`" or depth or text[j - 1] == "$":
                depth += 1
        elif template and ch == "}" and depth:
            depth -= 1
        elif depth == 0 and text.startswith(quote, j):
            return start + len(quote), j, j + len(quote)
        j += 1
    return start + len(quote), n, n


def _keeps_literal(text: str, start: int, end: int, body: str) -> bool:
    """Whether a literal is a NAME the snippet may show: a subscript key
    (``self.config["model"]``, ``OPTIONS["fast"]``) or the setting a getter reads
    (``os.getenv("MODEL")``). Any other literal is a value: a model default at best,
    a credential at worst (``pick(key="sk-…")``, ``getenv("MODEL", "<value>")``)."""
    if not _SNIPPET_KEY.fullmatch(body) or _TOKEN_SHAPE.match(body):
        return False
    name = _VERSION_DOT.sub("_", body)  # ``Llama-3.1-8B`` is one part (6130024346 m3)
    dotted = "." in name
    if not all(
        len(p) < 8
        or (_plain_identifier(p) and (not dotted or _DOTTED_PART.fullmatch(p)))
        for p in name.split(".")
    ):
        return False  # a key piece in a (dotted) name (review 6127363316 m2)
    before = text[:start].rstrip()
    after = text[end:].lstrip()
    if before.endswith("[") and after.startswith("]"):
        return True
    return bool(_SETTING_GETTER.search(before)) and after[:1] in (",", ")", "")


def _template(body: str, dollar: bool) -> str:
    """A template's body with its static text masked: the replacement fields that
    are plain names stay (``gpt-{v}``, ``${cfg.model}``), and so does static text
    too short to be a credential; the rest reads as :data:`MASKED`."""
    out: list[str] = []
    pos = 0
    for m in _TEMPLATE_FIELD.finditer(body):
        if m.group(0).startswith("$") != dollar:
            continue
        out.append(body[pos : m.start()])
        out.append(m.group(0))
        pos = m.end()
    out.append(body[pos:])
    shown = [
        part if i % 2 or not part or (
            _TEMPLATE_TEXT.fullmatch(part) and not _TOKEN_SHAPE.match(part)
        ) else MASKED
        for i, part in enumerate(out)
    ]
    return "".join(shown)


def _regex_end(text: str, start: int) -> tuple[int | None, int]:
    """``(closing slash, literal end)`` of the JavaScript regex literal whose
    opening ``/`` is at ``start`` (its end after its flags); an unterminated one is
    ``(None, len(text))``. A ``/`` inside a character class or after a backslash
    does not end it."""
    j = start + 1
    n = len(text)
    in_class = False
    while j < n:
        ch = text[j]
        if ch == "\\":
            j += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            return j, j + 1 + len(_REGEX_FLAGS.match(text, j + 1).group(0))
        j += 1
    return None, n


def _starts_regex(text: str, i: int, out: list[str]) -> bool:
    """Whether the ``/`` at ``i`` opens a regex literal: it follows an operator or
    an opening bracket (or starts the text), and it is no ``//`` or ``/*`` comment."""
    if text.startswith(("//", "/*"), i):
        return False
    if not out:
        return True
    # whitespace is collapsed: the last token is in the tail
    before = "".join(out[-12:]).rstrip()
    if not before:
        return len(out) <= 12
    if before.endswith(("++", "--")):
        return False  # ``x++ / 2``: a postfix operator, then a division
    return before[-1] in _REGEX_AFTER or bool(_RETURN_END.search(before))


def _hex_key(span: str) -> bool:
    return any(c.isdigit() for c in span) and any(c.isalpha() for c in span)


def _plain_identifier(run: str) -> bool:
    """A run of token characters that is a NAME (``AutoModelForSeq2SeqLM``,
    ``OPENAI_API_KEY_SECONDARY``, ``deployment_name_gpt4o``,
    ``gpt-4o-mini-2024-07-18``):
    it starts with a letter or ``_``, no part of it starts a credential format, it
    has no hex key run, and every ``_`` / ``-`` part is a plain part
    (:data:`_PLAIN_PART`)."""
    if not run or not (run[0].isalpha() or run[0] == "_"):
        return False
    if any(_hex_key(m.group(0)) for m in _HEX_SPAN.finditer(run)):
        return False
    if _UUID.fullmatch(run) or (
        _GROUPED_KEY.fullmatch(run) and len({len(p) for p in run.split("-")}) == 1
    ):
        return False  # xxxx-xxxx-xxxx: a grouped key, never a name (6130024346 M1)
    starts = [0, *(m.end() for m in _PART_SEP.finditer(run))]
    if any(_TOKEN_SHAPE.match(run, i) for i in starts):
        return False
    return all(
        _PLAIN_PART.fullmatch(part) and not _random_letters(part)
        for part in _PART_SEP.split(run)
    )


def _random_letters(part: str) -> bool:
    """A single-case letter part of 16+ characters that does not read like words:
    under a quarter vowels (``y`` counted), five consonants in a row, or four of the
    letters words seldom use (``jqxzvkwf``). About 2% of random 20-letter runs still
    pass (review 6130024346 m2; was 100%)."""
    if not _LONG_LETTERS.fullmatch(part):
        return False
    letters = part.rstrip("0123456789").lower()
    vowels = sum(c in "aeiouy" for c in letters)
    rare = sum(c in _RARE_LETTERS for c in letters)
    consonants = bool(_CONSONANT_RUN.search(letters))
    return vowels * 4 < len(letters) or consonants or rare >= 4


def _key_marks(run: str) -> bool:
    """A run of 8 to 15 token characters that carries a key's marks: an 8+ hex run
    mixing digits and letters, a credential prefix, or a number of 12+ digits."""
    return (
        any(_hex_key(m.group(0)) for m in _HEX_SPAN.finditer(run))
        or bool(_TOKEN_SHAPE.match(run))
        or bool(_LONG_NUMBER.fullmatch(run))
    )


def _mask_runs(text: str) -> str:
    """Every run of 16 or more token characters that is not a plain identifier reads
    as :data:`MASKED`: whatever literal shape carries a credential (a regex, a
    subscript key, a setting name, bare text), no 8-character fragment of it reaches
    a snippet (review 6114092591, m3)."""
    def one(m: re.Match[str]) -> str:
        run = m.group(0)
        if len(run) < 16:
            return MASKED if _key_marks(run) else run
        return run if _plain_identifier(run) else MASKED

    return _TOKEN_RUN.sub(one, text)


def _mask_literals(text: str) -> str:
    return _mask_runs(_mask_quoted(text))


def _mask_quoted(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if text.startswith("/*", i):
            # a block comment: its text is no evidence, and its ``*/`` opens no regex
            j = text.find("*/", i + 2)
            out.append(f"/*{MASKED}" + ("" if j < 0 else "*/"))
            i = n if j < 0 else j + 2
            continue
        if c == "/" and _starts_regex(text, i, out):
            close, end = _regex_end(text, i)
            flags = "" if close is None else f"/{text[close + 1 : end]}"
            out.append(f"/{MASKED}{flags}")
            i = end
            continue
        if c not in _SNIPPET_QUOTES:
            out.append(c)
            i += 1
            continue
        template = c == "`" or bool(_FSTRING_PREFIX.search(text[:i]))
        body_start, body_end, end = _literal_end(text, i, template)
        body = text[body_start:body_end]
        closed = end > body_end
        if closed and template and len(text[i:body_start]) == 1:
            out.append(f"{c}{_template(body, c == '`')}{c}")
        elif closed and not template and _keeps_literal(text, i, end, body):
            out.append(text[i:end])
        else:
            out.append(f"{c}{MASKED}{c}")
        i = end
    return "".join(out)


def snippet_text(expr: str, limit: int = 60) -> str:
    """``expr`` as evidence text: its string literals masked, THEN cut at ``limit``
    characters. The only literals kept are names (see :func:`_keeps_literal`); a
    literal the cut leaves without its closing quote is masked too, so no part of a
    string value in the scanned code reaches a BOM, the compliance evidence or the
    PDF. Applying it again changes nothing."""
    text = _mask_literals(" ".join(expr.split()))
    if len(text) <= limit:
        return text
    return _mask_literals(text[:limit])
