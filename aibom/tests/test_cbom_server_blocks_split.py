"""QA stg4 N1: every server block is its own endpoint with its own TLS settings.

nginx sibling ``server {}`` blocks, Apache sibling ``<VirtualHost>`` blocks with the
same address, and HAProxy ``bind`` lines with their own options used to be merged
into one fact: the last block's ciphers won and an earlier block's RC4 was lost.
A server block inherits http-level ssl_* defaults unless it sets its own (nginx
merge semantics)."""

from __future__ import annotations

from pathlib import Path

from aibom.cbom.normalize import normalize_crypto
from aibom.cbom.pipeline import scan_crypto
from aibom.cbom.posture.extract_servers import extract_servers
from aibom.cbom.posture.model import EncryptionFact

TWO_BLOCKS = (
    "server {\n"
    "    listen 443 ssl;\n"
    "    server_name c-first.qa4-q4.test;\n"
    "    ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA;\n"
    "}\n"
    "server {\n"
    "    listen 8443 ssl;\n"
    "    server_name c-second.qa4-q4.test;\n"
    "    ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n"
    "}\n"
)


def _basis(fact: EncryptionFact) -> dict[str, str | None]:
    return {item.name: item.value for item in fact.basis}


def _by_endpoint(facts: tuple[EncryptionFact, ...]) -> dict[str, dict]:
    return {_basis(f).get("endpoints"): _basis(f) for f in facts}


def test_nginx_two_server_blocks_are_two_endpoints() -> None:
    facts = extract_servers(TWO_BLOCKS, "nginx.conf")
    rows = _by_endpoint(facts)
    assert set(rows) == {"c-first.qa4-q4.test:443", "c-second.qa4-q4.test:8443"}
    first = rows["c-first.qa4-q4.test:443"]
    second = rows["c-second.qa4-q4.test:8443"]
    assert first["listen"] == "443" and second["listen"] == "8443"
    assert "TLS_RSA_WITH_RC4_128_SHA" in first["cipher_suite"]
    assert second["cipher_suite"] == "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    assert [f.line for f in facts] == [2, 7]
    assert len({f.id for f in facts}) == 2


def test_nginx_weak_suite_stays_on_its_own_block(tmp_path: Path) -> None:
    (tmp_path / "nginx.conf").write_text(TWO_BLOCKS, encoding="utf-8")
    run = normalize_crypto(scan_crypto(tmp_path), duration_of_scan=0.0)
    facts = [r for r in run["cbom_posture"]["facts"] if r["kind"] == "tls_endpoint"]
    weak = {
        r["address"]: {w["suite"] for w in (r.get("net") or {}).get("weak_suites", [])}
        for r in facts
    }
    assert weak == {
        "nginx.server[1]": {"TLS_RSA_WITH_RC4_128_SHA"},
        "nginx.server[2]": set(),
    }


def test_nginx_server_inherits_http_ssl_defaults_unless_overridden() -> None:
    text = (
        "http {\n"
        "  ssl_protocols TLSv1 TLSv1.2;\n"
        "  ssl_ciphers RC4-SHA;\n"
        "  ssl_ecdh_curve secp384r1;\n"
        "  server { listen 443 ssl; server_name a.test; }\n"
        "  server { listen 8443 ssl; server_name b.test;\n"
        "           ssl_protocols TLSv1.3; ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384; }\n"
        "}\n"
    )
    rows = _by_endpoint(extract_servers(text, "nginx.conf"))
    a, b = rows["a.test:443"], rows["b.test:8443"]
    assert a["cipher_suite"] == "TLS_RSA_WITH_RC4_128_SHA"
    assert a["protocol_min"] == "TLSv1" and a["curves"] == "secp384r1"
    assert b["cipher_suite"] == "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    assert b["protocol_min"] == "TLSv1.3" and b["curves"] == "secp384r1"


def test_nginx_one_block_keeps_its_address_and_endpoints() -> None:
    text = (
        "server {\n  listen 443 ssl;\n  listen 8443 ssl;\n"
        "  server_name a.test b.test;\n  ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384;\n}\n"
    )
    (fact,) = extract_servers(text, "nginx.conf")
    assert fact.address == "nginx.server[1]"
    assert _basis(fact)["endpoints"] == "a.test:443,a.test:8443,b.test:443,b.test:8443"


def test_apache_same_address_virtualhosts_are_two_endpoints() -> None:
    text = (
        "<VirtualHost *:443>\n  ServerName a.example.test\n  SSLEngine on\n"
        "  SSLCipherSuite RC4-SHA\n</VirtualHost>\n"
        "<VirtualHost *:443>\n  ServerName b.example.test\n  SSLEngine on\n"
        "  SSLCipherSuite ECDHE-RSA-AES256-GCM-SHA384\n</VirtualHost>\n"
    )
    facts = extract_servers(text, "apache2/sites-enabled/x.conf")
    rows = _by_endpoint(facts)
    assert rows["a.example.test:443"]["cipher_suite"] == "TLS_RSA_WITH_RC4_128_SHA"
    assert (
        rows["b.example.test:443"]["cipher_suite"]
        == "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    )
    assert [f.address for f in facts] == [
        "apache.virtualhost[1]",
        "apache.virtualhost[2]",
    ]


def test_haproxy_binds_with_their_own_ciphers_are_separate() -> None:
    text = (
        "global\n    ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256\n"
        "frontend web\n"
        "    bind :443 ssl crt /a.pem ciphers RC4-SHA\n"
        "    bind :8443 ssl crt /b.pem\n"
        "    default_backend app\n"
        "backend app\n"
        "    server s1 10.0.0.1:443 ssl verify required\n"
        "    server s2 10.0.0.2:443 ssl verify none\n"
    )
    facts = [f for f in extract_servers(text, "haproxy.cfg") if "frontend" in f.address]
    rows = {_basis(f)["listen_declared"]: _basis(f) for f in facts}
    assert set(rows) == {":443", ":8443"}
    assert rows[":443"]["cipher_suite"] == "TLS_RSA_WITH_RC4_128_SHA"
    assert rows[":443"]["cert_path"] == "/a.pem"
    assert rows[":8443"]["cipher_suite"] == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    assert rows[":8443"]["cert_path"] == "/b.pem"
    assert len({f.address for f in facts}) == 2


def test_haproxy_binds_sharing_settings_stay_one_fact() -> None:
    text = "frontend web\n    bind :443 ssl crt /a.pem\n    bind :8443 ssl crt /a.pem\n"
    (fact,) = extract_servers(text, "haproxy.cfg")
    assert fact.address == "haproxy.frontend[1]"
    assert _basis(fact)["listen_declared"] == ":443,:8443"
