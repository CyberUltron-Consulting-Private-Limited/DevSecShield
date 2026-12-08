"""Staging QA stg4 N4: MySQL 10.232.0.21:3306 (dh_bits 2048) listed its five DHE AEAD suites as weak ("finite-field
DHE"); Mozilla's Intermediate profile accepts DHE-RSA-AES128/256-GCM and DHE-RSA-CHACHA20-POLY1305 over ffdhe2048.
And one weak suite carried two reason texts (the probe's generic "obsolete" class beside the name rule's "RC4").
Now a DHE AEAD suite over a group of at least 2048 bits is not weak, a DHE CBC suite or a 1024-bit group still is,
and every suite has one reason text, for new rows (the probe facts) and stored rows (a posture fact's net block)."""
from __future__ import annotations

from backend.utilities.cbom_sources import network_estate as NE

MYSQL_DHE = ["TLS_DHE_RSA_WITH_AES_128_CCM", "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_CCM",
             "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"]


def _weak_rows(facts: dict) -> dict[str, list[str]]:
    classes = NE.weak_classes(facts)
    rows: dict[str, list[str]] = {}
    for reason, suites in classes.items():
        for suite in suites:
            rows.setdefault(suite, []).append(reason)
    return rows


def test_dhe_aead_over_2048_bits_is_not_weak() -> None:
    facts = {"dh_bits": 2048, "weak_ciphers_accepted": {"dhe": MYSQL_DHE + ["TLS_DHE_RSA_WITH_AES_128_CBC_SHA"]}}
    assert NE.weak_classes(facts) == {"dhe": ["TLS_DHE_RSA_WITH_AES_128_CBC_SHA"]}
    for suite in MYSQL_DHE:
        assert NE.dhe_suite_acceptable(suite, 2048), suite
    assert NE.dhe_suite_acceptable("DHE-RSA-AES256-GCM-SHA384", 3072)  # the OpenSSL name too


def test_dhe_aead_over_a_small_or_unknown_group_stays_weak() -> None:
    for facts in ({"dh_bits": 1024, "weak_ciphers_accepted": {"dhe": MYSQL_DHE}},
                  {"weak_ciphers_accepted": {"dhe": MYSQL_DHE}}):
        assert NE.weak_classes(facts) == {"dhe": MYSQL_DHE}
    assert NE.dh_group_bits({"server_temp_key": "DH, 2048 bits"}) == 2048
    assert NE.dh_group_bits({"negotiated_group": "ffdhe3072"}) == 3072
    assert not NE.dhe_suite_acceptable("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 2048)  # not a DHE row at all


def test_one_reason_text_per_suite() -> None:
    assert NE.one_reason_text(["obsolete", "RC4"]) == ["RC4"]
    assert NE.one_reason_text(["obsolete", "64-bit block (DES / 3DES / IDEA)"]) == ["64-bit block (DES / 3DES / IDEA)"]
    assert NE.one_reason_text(["dhe", "finite-field DHE"]) == ["dhe"]
    assert NE.one_reason_text(["cbc", "dhe"]) == ["cbc", "dhe"]  # two real reasons stay two
    assert NE.one_reason_text(["obsolete"]) == ["obsolete"]  # SEED, IDEA: the class is the only reason


def test_stored_rows_read_the_same() -> None:
    net = {"dh_bits": 2048, "weak_suites": [
        {"suite": "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "reasons": ["dhe"]},
        {"suite": "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "reasons": ["finite-field DHE"]},
        {"suite": "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "reasons": ["cbc", "dhe"]},
        {"suite": "TLS_RSA_WITH_RC4_128_SHA", "reasons": ["obsolete", "RC4"]}]}
    rows = {r["suite"]: r["reasons"] for r in NE.net_weak_suites(net)}
    assert rows == {"TLS_DHE_RSA_WITH_AES_128_CBC_SHA": ["cbc", "dhe"], "TLS_RSA_WITH_RC4_128_SHA": ["RC4"]}
    # without a recorded group size the stored DHE rows are kept (never assumed 2048)
    assert len(NE.net_weak_suites({**net, "dh_bits": None})) == 4


def test_the_d7_net_block_of_the_mysql_endpoint_lists_no_dhe_aead() -> None:
    """The run 64 MySQL facts (dh_bits 2048, five DHE AEAD suites in the probe's dhe class) as D7's net block."""
    from types import SimpleNamespace

    facts = {"tls": True, "versions": {"TLSv1.2": True, "TLSv1.3": True}, "dh_bits": 2048,
             "cipher_suites": {"TLSv1.2": [{"name": n} for n in MYSQL_DHE + ["TLS_RSA_WITH_RC4_128_SHA"]]},
             "weak_ciphers_accepted": {"dhe": MYSQL_DHE, "obsolete": ["TLS_RSA_WITH_RC4_128_SHA"]}}
    item = SimpleNamespace(facts=facts, collection=SimpleNamespace(label="MySQL 8.4"), row={"title": "mysql"},
                           codes=(), impact="Low")
    endpoint = NE.TlsEndpoint(observed=NE.Observed("10.232.0.21:3306", item), service="mysql", starttls=False,
                              grade=NE.grade_tls(facts), suites=NE.accepted_suites(facts), suites_complete={},
                              groups=())
    net = NE.tls_net(endpoint, "probed")["net"]
    assert [(w["suite"], w["reasons"]) for w in net["weak_suites"]] == [("TLS_RSA_WITH_RC4_128_SHA", ["RC4"])]


def test_rows_stored_once_per_class_read_as_one_row_per_suite() -> None:
    """The team roll-up's net block lists a suite once per probe class; D7 reads one row per suite."""
    net = {"dh_bits": 2048, "weak_suites": [
        {"suite": "TLS_RSA_WITH_RC4_128_SHA", "reasons": ["obsolete"]},
        {"suite": "TLS_RSA_WITH_RC4_128_SHA", "reasons": ["static_rsa"]},
        {"suite": "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "reasons": ["dhe"]},
        {"suite": "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "reasons": ["cbc"]},
        {"suite": "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "reasons": ["dhe"]}]}
    rows = [(r["suite"], r["reasons"]) for r in NE.net_weak_suites(net)]
    assert rows == [("TLS_RSA_WITH_RC4_128_SHA", ["obsolete", "static_rsa"]),
                    ("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", ["cbc", "dhe"])]


def test_the_roll_up_net_block_keeps_the_dh_group_size() -> None:
    import inspect

    from backend.utilities.dashboard import cbom_team_rollup as ROLLUP

    assert '"dh_bits": facts["dh_bits"]' in inspect.getsource(ROLLUP._probed_tls_fact)
