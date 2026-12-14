"""PR #500, finishing review 6066887930 finding 2 (the ``Object.assign`` family).

Round 8 gave three layouts an owner (``module.exports =``, a member target, a
function's ``return``). The review's rule was wider: a crypto-named literal inside an
``Object.assign`` / merge argument never falls below an unconfirmed asset. Layouts
that still gave no row on 5dea6059 (each is 3DES-CBC High on dev):

* a merge whose result nothing holds: a call argument, ``export default``, an arrow
  body, a merge into a target no crypto call reads;
* the other merge spellings (``_.merge``, ``deepmerge``) and ``Object.freeze`` when
  unread;
* ``config/index.js`` read through ``require('../config')``: a directory module is
  imported by its directory's name, never as ``index``.

Proven reads are confirmed (``config_read_at``); the rest are unconfirmed rows (Low,
``unverified_severity: high``, the scan "unverified"), never a clean A.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aibom.integrations.cbom_devsecshield import scan_crypto_to_devsecshield

CRYPTO = "const crypto = require('crypto');\n"
VALUE = "{ cipher: 'des-ede3-cbc' }"


def _scan(tmp_path: Path, files: dict[str, str]) -> dict:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return scan_crypto_to_devsecshield(str(tmp_path), level=4)


def _3des(out: dict) -> list[dict]:
    return [r for r in out["results"] if r["title"].startswith("3DES")]


@pytest.mark.parametrize(
    "text",
    [
        f"start(Object.assign({{}}, defaults, {VALUE}));\n",
        f"Object.assign(opts, {VALUE});\n",
        f"export default Object.assign({{}}, base, {VALUE});\n",
        "export default Object.assign({}, base, {\n  cipher: 'des-ede3-cbc',\n});\n",
        f"const load = () => Object.assign({{}}, defaults, {VALUE});\n",
        f"module.exports = Object.assign({{}}, d, {{ tls: {VALUE} }});\n",
        f"const s = _.merge({{}}, defaults, {VALUE});\n",
        f"start(_.merge({{}}, defaults, {VALUE}));\n",
        f"module.exports = deepmerge(base, {VALUE});\n",
        f"module.exports = Object.freeze({VALUE});\n",
    ],
    ids=["call-argument", "bare-target", "export-default", "export-default-lines",
         "arrow-body", "nested", "lodash-merge", "lodash-merge-argument",
         "deepmerge", "freeze"],
)
def test_an_unread_merge_setting_is_an_unconfirmed_asset(tmp_path, text):
    out = _scan(tmp_path, {"src/conf.js": text})
    rows = _3des(out)
    assert len(rows) == 1, out["results"]
    row = rows[0]
    assert row.get("config_status") == "unconfirmed", row
    assert (row["impact"], row.get("unverified_severity")) == ("Low", "high"), row
    scores = out["cbom_scores"]
    assert scores["risk_posture_status"] == "unverified", scores
    assert scores["risk_grade"] != "A", scores
    assert scores["risk_unverified"]["worst"] == "high", scores


@pytest.mark.parametrize(
    ("files", "read_at"),
    [
        (
            {
                "config/base.js": "module.exports = { mode: 'x' };\n",
                "config/index.js": "module.exports = "
                f"Object.assign({{}}, require('./base'), {VALUE});\n",
                "lib/enc.js": CRYPTO + "const conf = require('../config');\n"
                "module.exports = (k, iv) =>"
                " crypto.createCipheriv(conf.cipher, k, iv);\n",
            },
            "lib/enc.js:3",
        ),
        (
            {
                "src/conf.js": "import base from './base.js';\n"
                f"export default Object.assign({{}}, base, {VALUE});\n",
                "src/use.js": "import crypto from 'crypto';\n"
                "import settings from './conf.js';\n"
                "const c = crypto.createCipheriv(settings.cipher, key, iv);\n",
            },
            "src/use.js:3",
        ),
        (
            {
                "src/a.js": CRYPTO
                + f"const load = () => Object.assign({{}}, defaults, {VALUE});\n"
                "const settings = load();\n"
                "const c = crypto.createCipheriv(settings.cipher, key, iv);\n",
            },
            "4",
        ),
        (
            {
                "src/a.js": CRYPTO
                + f"const settings = _.merge({{}}, defaults, {VALUE});\n"
                "const c = crypto.createCipheriv(settings.cipher, key, iv);\n",
            },
            "3",
        ),
    ],
    ids=["directory-index", "export-default", "arrow-body", "lodash-merge"],
)
def test_a_merge_setting_a_crypto_call_reads_is_confirmed(tmp_path, files, read_at):
    rows = _3des(_scan(tmp_path, files))
    assert len(rows) == 1, rows
    row = rows[0]
    assert row.get("config_status") is None and row["impact"] == "High", row
    assert str(row.get("config_read_at") or "").endswith(read_at), row


def test_a_directory_module_is_not_linked_by_the_word_index(tmp_path):
    """``config/index.js`` is imported as ``../config``; a file that imports some
    other ``index`` is no reader of it."""
    out = _scan(
        tmp_path,
        {
            "config/index.js": f"module.exports = Object.assign({{}}, d, {VALUE});\n",
            "lib/enc.js": CRYPTO + "const other = require('../other/index');\n"
            "module.exports = (k, iv) => crypto.createCipheriv(other.cipher, k, iv);\n",
        },
    )
    rows = _3des(out)
    assert len(rows) == 1 and rows[0].get("config_status") == "unconfirmed", rows


@pytest.mark.parametrize(
    "text",
    [
        "const s = Object.assign({}, d, { title: 'AES 256 encryption' });\n",
        "const s = Object.assign({}, d, { weak: alg === 'md5' });\n",
        "const s = Object.assign({}, d, { bad: ['md5', 'sha1'].includes(alg) });\n",
    ],
    ids=["label", "comparison", "membership"],
)
def test_a_mention_inside_a_merge_is_still_no_asset(tmp_path, text):
    out = _scan(tmp_path, {"src/a.js": text})
    assert not [r for r in out["results"] if r.get("finding_codes")], out["results"]
    assert out["cbom_scores"]["risk_posture_status"] == "scored"


def test_an_unread_merge_setting_in_test_code_is_not_scored(tmp_path):
    text = f"start(Object.assign({{}}, defaults, {VALUE}));\n"
    out = _scan(tmp_path, {"tests/conf.test.js": text})
    rows = _3des(out)
    assert len(rows) == 1 and rows[0].get("code_context") == "test", out["results"]
    scores = out["cbom_scores"]
    assert (scores["risk_grade"], scores["risk_posture_status"]) == ("A", "scored")
    assert scores["risk_unverified"] is None


def test_an_unread_strong_merge_setting_is_inventory_not_a_finding(tmp_path):
    text = "start(Object.assign({}, defaults, { cipher: 'aes-256-gcm' }));\n"
    out = _scan(tmp_path, {"src/conf.js": text})
    rows = [r for r in out["results"] if r["title"].startswith("AES")]
    assert len(rows) == 1 and not rows[0].get("finding_codes"), out["results"]
    assert out["cbom_scores"]["risk_unverified"] is None
    assert out["cbom_scores"]["risk_grade"] == "A"
