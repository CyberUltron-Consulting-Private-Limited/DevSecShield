"""PR #500, finishing review 6109612281 blocker (b): an options object handed to an
ordinary call.

On 6f102921e a crypto-named setting inside an object literal passed to a call that is
neither a crypto API nor a merge (``new Client({ digest: 'md5' })``,
``app.use(session({ cipher: ... }))``) was turned into a mention: no row, and a scan
whose only weak crypto was that setting read a clean ``0 · A``. Each case is High on
dev. The rule this PR set up is that a crypto-named setting never falls below an
unconfirmed asset, so the floor that covered merge callees now covers every callee
except the ones that only print, log, send or translate their argument.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from aibom.integrations.cbom_devsecshield import scan_crypto_to_devsecshield

_WEAK = ("MD5", "SHA-1", "SHA1", "3DES", "DES")


def _scan(tmp_path: Path, files: dict[str, str]) -> dict:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return scan_crypto_to_devsecshield(str(tmp_path), level=4)


def _weak(out: dict) -> list[dict]:
    return [r for r in out["results"] if r["title"].upper().startswith(_WEAK)]


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("src/a.js", "const c = new Client({ digest: 'md5' });\n"),
        ("src/a.js", "const c = new Client({\n  host: h,\n  checksum: 'md5',\n});\n"),
        ("src/a.js", "app.use(session({ cipher: 'des-ede3-cbc' }));\n"),
        (
            "src/a.js",
            "app.use(cookieSession({ name: 's', keys, algorithm: 'sha1' }));\n",
        ),
        ("src/a.py", "client = Client(options={'checksum': 'md5'})\n"),
        ("src/a.py", "vault = Vault(config={'hash_algorithm': 'md5'})\n"),
    ],
    ids=["new-client", "new-client-lines", "session", "cookie-session",
         "py-options", "py-vault-config"],
)
def test_an_options_object_handed_to_a_call_is_never_below_unconfirmed(
    tmp_path, name, text
):
    out = _scan(tmp_path, {name: text})
    rows = _weak(out)
    assert len(rows) == 1, out["results"]
    row = rows[0]
    if row.get("config_status") == "unconfirmed":
        assert (row["impact"], row.get("unverified_severity")) == ("Low", "high"), row
    else:
        # confirmed through a library-key rule, as on dev
        assert row.get("config_status") is None and row["impact"] == "High", row
    scores = out["cbom_scores"]
    assert scores["risk_grade"] != "A", scores
    if row.get("config_status") == "unconfirmed":
        assert scores["risk_posture_status"] == "unverified", scores


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("src/a.js", "logger.info({ cipher: 'des-ede3-cbc' });\n"),
        ("src/a.js", "console.log({ digest: 'md5' });\n"),
        ("src/a.js", "res.json({ algorithm: 'md5' });\n"),
        ("src/a.js", "t('enc.label', { cipher: 'des-ede3-cbc' });\n"),
        ("src/a.js", "this.logger.warn({ digest: 'md5' });\n"),
        ("src/a.py", "logging.info({'checksum': 'md5'})\n"),
    ],
    ids=["logger-info", "console-log", "res-json", "translate", "member-logger",
         "py-logging"],
)
def test_an_object_handed_to_an_output_call_stays_a_mention(tmp_path, name, text):
    out = _scan(tmp_path, {name: text})
    assert not _weak(out), out["results"]
    scores = out["cbom_scores"]
    assert (scores["risk_grade"], scores["risk_posture_status"]) == ("A", "scored")
    assert scores["risk_unverified"] is None
