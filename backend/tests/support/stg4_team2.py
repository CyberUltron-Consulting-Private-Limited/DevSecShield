"""Staging QA round 4 lane q1 (``qa/stg4/q1``, 4 Dec 2026), team 2's shape as a test fixture (R3-01).

Team 2 printed "Unexplained difference +6": the view folds an asset two sources read (``resource_identity``: one
host key, setting or signing key at one target and location) while the register keys such a row per source (the
estate's ``_linkless`` rows: no certificate, endpoint or cloud id), so the register held one row per source where the
view counted one occurrence. Per-source differences (register rows minus view occurrences) on staging: lab-linux-tier1
+5, oidc +2, k8s-tier1 +2, k8s-tier2 +1, saml -2, mysql -2, mssql -1, postgres -1.

The runs (real classifier, estate and register through ``QA3Team.run``):

* ``linux``: lab-linux-tier1 reads five host settings and keys of one host;
* ``idp``: lab-saml-metadata reads two IdP signing keys of one JWKS;
* ``again``: lab-linux-tier2 reads the same five (later: the view keeps tier2's), lab-oidc-discovery the same two
  signing keys (later: the view keeps oidc's) and one signing key of its own; lab-mysql a TLS endpoint;
* ``k8s``: lab-k8s-tier1 reads the mysql endpoint too (an estate endpoint both read: the view and the register count
  it once, each under another source).
"""
from __future__ import annotations

from typing import Any

HOST = "linux01.payments.example.com"  # a fully qualified name: one host whichever source read it (no scope suffix)
IDP = "https://idp.payments.example.com"

LINUX_SHARED: list[dict[str, Any]] = [
    {"type": "ssh_host_key", "target": HOST, "location": "/etc/ssh/ssh_host_rsa_key.pub", "name": "RSA host key",
     "algorithm": "ssh-rsa", "key_size": 3072, "facts": {"type": "ssh-rsa", "bits": 3072}},
    {"type": "ssh_host_key", "target": HOST, "location": "/etc/ssh/ssh_host_ecdsa_key.pub", "name": "ECDSA host key",
     "algorithm": "ecdsa-sha2-nistp256", "key_size": 256, "facts": {"type": "ecdsa-sha2-nistp256", "bits": 256}},
    {"type": "ssh_host_key", "target": HOST, "location": "/etc/ssh/ssh_host_ed25519_key.pub",
     "name": "Ed25519 host key", "algorithm": "ssh-ed25519", "key_size": 256, "facts": {"type": "ssh-ed25519",
                                                                                      "bits": 256}},
    {"type": "private_key", "target": HOST, "location": "/etc/pki/tls/private/app.key", "name": "app.key",
     "algorithm": "RSA", "key_size": 2048, "facts": {"key_alg": "RSA", "bits": 2048}},
    {"type": "private_key", "target": HOST, "location": "/etc/pki/tls/private/api.key", "name": "api.key",
     "algorithm": "EC", "key_size": 256, "facts": {"key_alg": "EC", "bits": 256}},
]


def _signing(kid: str, alg: str = "RS256") -> dict[str, Any]:
    return {"type": "signing_key", "target": IDP, "location": f"{IDP}/jwks#{kid}", "name": f"JWKS key {kid}",
            "algorithm": "RSA", "key_size": 2048, "facts": {"source": "idp", "kid": kid, "signature_alg": alg}}


IDP_SHARED = [_signing("k1"), _signing("k2")]
IDP_OWN = [_signing("k3")]
MYSQL_TLS = {"type": "tls_endpoint", "target": "mysql.payments.example.com",
             "location": "mysql.payments.example.com:3306", "name": "MySQL TLS",
             "algorithm": "TLS_AES_256_GCM_SHA384",
             "facts": {"service": "tls", "mode": "full", "negotiated_version": "TLSv1.3",
                       "negotiated_cipher": "TLS_AES_256_GCM_SHA384", "negotiated_group": "X25519",
                       "versions": {"TLSv1.2": True, "TLSv1.3": True}, "tls": True}}

RUNS = ("linux", "idp", "again", "k8s")
# register rows minus view occurrences, per source: each fold the view makes and the register keeps apart (+ on the
# source whose observation the view dropped); the endpoint two sources read is one estate asset both ways, only the
# source it is filed under differs (the view keeps the newer read, lab-k8s-tier1's; the register files it under the
# first, lab-mysql's): +1 / -1, the staging "saml -2" / "mysql -2" shape, which nets to 0
EXPECTED_DELTAS = {"lab-linux-tier1": 5, "lab-saml-metadata": 2, "lab-mysql": 1, "lab-k8s-tier1": -1,
                   "lab-linux-tier2": 0, "lab-oidc-discovery": 0}
FOLDS_KEPT_APART = 7  # 5 host keys and settings + 2 signing keys


def build(team: Any) -> None:
    """Write team 2's runs into ``team`` (a ``support.qa3_team.QA3Team`` built with ``runs=()``)."""
    team.run("linux", "done", [("lab-linux-tier1", "linux_servers", "success", "ok", LINUX_SHARED, None)])
    team.run("idp", "done", [("lab-saml-metadata", "saml_metadata", "success", "ok", IDP_SHARED, None)])
    team.run("again", "done", [
        ("lab-linux-tier2", "linux_servers", "success", "ok", LINUX_SHARED, None),
        ("lab-oidc-discovery", "oidc_discovery", "success", "ok", IDP_SHARED + IDP_OWN, None),
        ("lab-mysql", "database", "success", "ok", [MYSQL_TLS], None)])
    team.run("k8s", "done", [("lab-k8s-tier1", "kubernetes", "success", "ok", [MYSQL_TLS], None)])
