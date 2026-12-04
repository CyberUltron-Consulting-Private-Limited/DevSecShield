"""Staging QA stg4 N2: a private root CA that the server sends itself is not trusted.

MySQL 10.232.0.21:3306 sends its leaf and the lab's self-signed root (chain_issuer "self", chain_top) and graded
A; PostgreSQL 10.232.0.20:5432, leaf from the same CA without the root (chain_issuer "missing"), graded T. The scan
node records no trust result for a sent root, so a sent self-signed root is trusted only when it is a root of the
public (Mozilla / certifi) bundle; otherwise the grade is T ("if trusted: X"), like SSL Labs. The leaf of that
private CA is the team's (configurable, observed), as the PostgreSQL leaf already was."""
from __future__ import annotations

import hashlib

import certifi
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from backend.utilities.cbom_sources import agility as AG
from backend.utilities.cbom_sources import network_estate as NE

LAB_ROOT_SPKI = "25195c0f447f5742c460d31a80ce9f0a790582cea5b224ef50b726c6e1e3e3e4"  # run 64, 10.232.0.21:3306#chain[1]
LAB_ROOT = "O=ZeroShield Lab,CN=ZS CBOM Lab Root CA"


def _public_root() -> tuple[str, str]:
    with open(certifi.where(), "rb") as fh:
        cert = next(c for c in x509.load_pem_x509_certificates(fh.read()) if c.serial_number > 0)
    spki = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return cert.subject.rfc4514_string(), hashlib.sha256(spki).hexdigest()


def _facts(service: str, port: int, name: str) -> dict:
    return {"service": service, "protocol_label": service.upper(), "tls": True, "port": port,
            "versions": {"TLSv1.2": True, "TLSv1.3": True},
            "cipher_suites": {"TLSv1.3": [{"name": "TLS_AES_256_GCM_SHA384"}],
                              "TLSv1.2": [{"name": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}]},
            "cipher_suites_complete": {"TLSv1.2": True, "TLSv1.3": True}, "enumeration": {"complete": True},
            "negotiated_version": "TLSv1.3", "negotiated_group": "secp256r1",
            "leaf": {"subject": f"O=ZeroShield Lab,CN={name}", "issuer": LAB_ROOT, "key_alg": "RSA", "key_size": 2048,
                     "sig_alg": "sha256WithRSAEncryption", "self_signed": False, "not_after": "2027-12-01T00:00:00Z"}}


def _leaf(name: str, issuer_link: str, top: bool) -> dict:
    return {"subject": f"O=ZeroShield Lab,CN={name}", "issuer": LAB_ROOT, "chain_issuer": issuer_link,
            "chain_top": top, "self_signed": False, "is_ca": False, "aia_ca_issuers": False,
            "sig_alg": "sha256WithRSAEncryption", "spki_sha256": "11" * 32}


def _root(spki: str = LAB_ROOT_SPKI, subject: str = LAB_ROOT) -> dict:
    return {"subject": subject, "issuer": subject, "chain_issuer": "self", "chain_top": True, "self_signed": True,
            "is_ca": True, "aia_ca_issuers": False, "sig_alg": "sha256WithRSAEncryption", "spki_sha256": spki}


def test_mysql_sending_the_private_root_grades_like_postgres_without_it() -> None:
    mysql = NE.grade_tls(_facts("mysql", 3306, "mysql.lab"), None,
                         [_leaf("mysql.lab", "sent", False), _root()]).record()
    postgres = NE.grade_tls(_facts("postgres", 5432, "pg.lab"), None, [_leaf("pg.lab", "missing", True)]).record()
    assert mysql["letter"] == postgres["letter"] == "T"
    assert mysql["if_trusted"] == postgres["if_trusted"] and mysql["if_trusted"] in ("A", "A-", "A+")
    assert "chain ends at a CA the scan node does not trust" in mysql["caps"]
    assert mysql["trust_checked"] is True


def test_kmip_sending_the_private_root_is_not_trusted() -> None:
    kmip = NE.grade_tls(_facts("kmip", 5696, "kms.lab"), None, [_leaf("kms.lab", "sent", False), _root()]).record()
    assert kmip["letter"] == "T"
    assert "chain ends at a CA the scan node does not trust" in kmip["caps"]


def test_a_sent_public_root_stays_trusted() -> None:
    subject, spki = _public_root()
    graded = NE.grade_tls(_facts("tls", 443, "www.example.com"), None,
                          [_leaf("www.example.com", "sent", False), _root(spki, subject)]).record()
    assert graded["letter"] != "T"
    assert NE.chain_issues([_leaf("x", "sent", False), _root(spki, subject)])["untrusted"] is False


def test_public_chain_without_the_root_is_unchanged() -> None:
    public = [{**_leaf("www.example.com", "sent", False), "aia_ca_issuers": True},
              {"subject": "CN=R11", "issuer": "CN=ISRG Root X1", "chain_issuer": "trusted", "chain_top": True,
               "self_signed": False, "is_ca": True, "sig_alg": "sha256WithRSAEncryption"}]
    assert NE.chain_issues(public) == {"incomplete": False, "untrusted": False, "sha1": False, "md5": False}


def test_a_lone_self_signed_leaf_keeps_its_own_reason() -> None:
    lone = [{"chain_issuer": "self", "chain_top": True, "self_signed": True, "is_ca": False}]
    assert NE.chain_issues(lone)["untrusted"] is False


def test_spki_is_kept_on_the_chain_facts_the_grade_reads() -> None:
    assert "spki_sha256" in NE._CHAIN_FACTS


def test_leaf_of_a_sent_private_root_is_configurable_like_postgres() -> None:
    ctx = AG.node_context()
    codes = ["QUANTUM_VULNERABLE"]
    mysql = AG.evaluate("node", "certificate", codes, _leaf("mysql.lab", "sent", False), ctx,
                        "10.232.0.21:3306#chain[0]")
    postgres = AG.evaluate("node", "certificate", codes, _leaf("pg.lab", "missing", True), ctx,
                           "10.232.0.20:5432#chain[0]")
    assert (mysql["fix_class"], mysql["confidence"]) == (postgres["fix_class"], postgres["confidence"]) == \
        ("configurable", "observed")
    # a public CA's leaf (names an AIA issuer) sent with its intermediate stays the CA's
    public = {**_leaf("www.example.com", "sent", False), "aia_ca_issuers": True}
    assert AG.cert_owner("certificate", public, "1.2.3.4:443#chain[0]") is None
    assert AG.cert_owner("certificate", _leaf("mysql.lab", "sent", False), "10.232.0.21:3306#chain[0]") == \
        "issued by a private CA"
