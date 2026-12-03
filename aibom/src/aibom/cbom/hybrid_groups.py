"""Hybrid key-establishment groups by their registered names, read from algid.

A source that pairs a classical curve with a lattice KEM (a fused TLS group token, or
a line such as "<KEM>-768 + X25519") names one construction: the IANA / IETF named
group (``X25519...768``, ``SecP256r1...768``), never the curve and never the pure KEM.
This module only looks names up in algid (the single source of algorithm identity,
backend/tests/test_algid_single_source.py); it holds no algorithm table of its own.
"""

from __future__ import annotations

import re

from aibom.cbom import algid

# A fused group token: the classical part first, then the post-quantum part.
_FUSED = re.compile(
    r"^(X25519|X448|SecP256r1|SecP384r1|P256|P384)[-_+ ]*(.+)$", re.IGNORECASE
)
_ALG_COMPONENTS = 9  # index of the components tuple in an algid row
_ALG_CONSTRUCTION = 6
_ALG_STATUS = 3


def _named(text: str | None) -> algid.Identity | None:
    ident = algid.resolve(text) if text and text.strip() else None
    return ident if ident is not None and ident.name else None


def named_group(
    token: str | None = None,
    *,
    classical: str | None = None,
    post_quantum: str | None = None,
) -> str | None:
    """The registered name of a hybrid group, or None when algid knows none.

    ``token`` is a fused spelling found in source (a curve name followed by the
    KEM's name and set, as TLS group names are written); otherwise ``classical``
    (a curve: ``X25519``, ``P-256``) and
    ``post_quantum`` (a pure parameter set) name the two components. Among algid's
    hybrid rows with exactly those components, a TLS named group wins, then a
    standard one, then the first by name.
    """
    if token:
        ident = _named(token)
        if ident is not None and ident.construction == "hybrid":
            return ident.name
        m = _FUSED.match(token.strip())
        if m:
            classical, post_quantum = m.group(1), m.group(2)
    cl, pq = _named(classical), _named(post_quantum)
    if cl is None or pq is None or cl.family_label == "PQ":
        return None
    if pq.family_label != "PQ" or pq.construction != "pure":
        return None
    want = {cl.name, pq.name}
    rows = [
        name
        for name, row in algid._ALGS.items()
        if row[_ALG_CONSTRUCTION] == "hybrid" and set(row[_ALG_COMPONENTS]) == want
    ]
    if not rows:
        return None
    tls = set(algid._TLS_GROUPS.values())
    rows.sort(
        key=lambda n: (n not in tls, algid._ALGS[n][_ALG_STATUS] != "standard", n)
    )
    return rows[0]


__all__ = ["named_group"]
