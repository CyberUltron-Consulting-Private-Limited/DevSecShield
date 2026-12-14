"""I1 — CBOM host adapter: the crypto lane as a DevSecShield peer scanner.

``scan_crypto_to_devsecshield`` is the CBOM peer of
:func:`aibom.integrations.devsecshield.scan_to_devsecshield`: it scans a repo on
disk through the real CBOM pipeline + normalizer and shapes the result into the
exact run-object the DevSecShield worker returns and the platform persists in
``Scan.scan_data`` (then serves through ``GET …/scan/{id}``).

These tests lock the contract that makes CBOM register with the SAME async job
lifecycle as the other scanners:

* the locked run-object fields (``results`` / ``cbom_json`` / ``duration_of_scan``)
  plus the additive ones (``cbom_compliance`` / ``cbom_scores`` /
  ``cbom_distributions``) the new ``CbomCryptoCharts`` bind to;
* each ``results[]`` row ALSO carries the legacy host keys the backend findings
  serializer (``backend/utilities/db/findings.py`` cbom branch) and the dashboard
  cbom branch (``backend/utilities/dashboard/scan.py``) read —
  ``algorithm_name`` / ``algorithm_type`` / ``crypto_strength`` / ``quantum_safe``
  / ``key_size`` / ``suggested_fix`` — so the existing CBOM dashboard + findings
  pages stay populated after the reconcile (additive, nothing discarded).

No mocks: the CBOM lane touches no network/LLM, so this drives the real fixture.
"""
from __future__ import annotations

import os

from aibom.integrations.cbom_devsecshield import scan_crypto_to_devsecshield

_HERE = os.path.dirname(os.path.abspath(__file__))
_FIXTURE = os.path.join(_HERE, "fixtures", "synthetic-crypto-app")


def _run() -> dict:
    return scan_crypto_to_devsecshield(_FIXTURE)


def test_run_object_carries_locked_and_additive_fields() -> None:
    run = _run()
    # locked contract fields (the cbom persist path reads results + cbom_json)
    assert run["results"], "no crypto findings — CBOM scan returns nothing"
    assert isinstance(run["cbom_json"], dict) and run["cbom_json"].get("components")
    assert isinstance(run["duration_of_scan"], float)
    # additive carry-through (charts + compliance + scores + graph) — never flattened
    assert run["cbom_distributions"]["algorithms"]
    assert run["cbom_compliance"], "tri-state compliance dropped"
    assert run["cbom_scores"], "scores dropped"
    # I1: the normalized crypto dependency graph reaches the run-object so the
    # backend scan-metadata branch (and the F1 dependency-graph viz) can read it.
    graph = run["cbom_graph"]
    assert graph["nodes"], "cbom_graph nodes dropped"
    assert graph["edges"], "cbom_graph edges dropped (cert->algorithm links)"
    ids = {n["id"] for n in graph["nodes"]}
    assert all(e["source"] in ids and e["target"] in ids for e in graph["edges"])


def test_every_finding_carries_host_dashboard_keys() -> None:
    """Each row must carry the legacy keys the backend findings serializer +
    dashboard cbom branch read, so neither goes blank after the reconcile."""
    required = {
        "title",
        "impact",
        "description",
        "location",
        "algorithm_name",
        "algorithm_type",
        "crypto_strength",
        "quantum_safe",
        "key_size",
        "suggested_fix",
        "compliance_controls",
        "owasp_top_10",
    }
    for row in _run()["results"]:
        missing = required - row.keys()
        assert not missing, f"finding row missing host keys: {missing}"
        assert row["algorithm_name"] == row["title"]
        # a finding's impact is one of the dashboard's recognized bands; a clean
        # inventory row (no finding code) has none
        if row["finding_codes"]:
            assert row["impact"] in {"Critical", "High", "Medium", "Low"}
        else:
            assert row["impact"] is None


def test_dashboard_semantics_are_meaningful() -> None:
    """Re-derive the key dashboard aggregates from the rows exactly as
    ``backend/utilities/dashboard/scan.py`` does, and assert they are non-blank
    and crypto-correct on the reference fixture."""
    rows = _run()["results"]
    # weak algorithms surface as crypto_strength == "weak"
    weak = [r for r in rows if r["crypto_strength"] == "weak"]
    assert weak, "no weak crypto surfaced to the dashboard"
    # certificates classify so the cert card counts them
    certs = [r for r in rows if r["algorithm_type"] == "certificate"]
    assert certs, "certificate not classified for the dashboard cert card"
    # quantum readiness: at least one row is quantum-vulnerable (qs is False);
    # non-algorithm rows are quantum-N/A (qs is None) and must NOT enter the
    # dashboard unknown bucket (algorithm-only Safe/Vulnerable).
    quantum_vulnerable = [r for r in rows if r["quantum_safe"] is False]
    assert quantum_vulnerable, "no quantum-vulnerable asset for the PQC card"
    for r in rows:
        # a vulnerable library row (the fixture pins cryptography==42.0.5, which has published advisories) is not
        # an algorithm either: quantum readiness does not apply to it
        if r["algorithm_type"] in {"certificate", "protocol", "key", "library"}:
            assert r["quantum_safe"] is None
        else:
            assert isinstance(r["quantum_safe"], bool)
    # Re-derive dashboard aggregates the same way scan.py / scan_list.py do.
    qr = {"quantum_safe": 0, "quantum_vulnerable": 0, "unknown": 0}
    for r in rows:
        qs = r["quantum_safe"]
        if qs is True:
            qr["quantum_safe"] += 1
        elif qs is False:
            qr["quantum_vulnerable"] += 1
    assert qr["unknown"] == 0
    denom = qr["quantum_safe"] + qr["quantum_vulnerable"]
    assert denom > 0
    score = round(qr["quantum_safe"] / denom * 100, 1)
    assert 0.0 <= score <= 100.0
    assert qr["quantum_safe"] + qr["quantum_vulnerable"] == sum(
        1 for r in rows if isinstance(r["quantum_safe"], bool)
    )


def test_weak_and_quantum_findings_get_a_remediation() -> None:
    rows = _run()["results"]
    for r in rows:
        assert r["suggested_fix"], "every finding needs a remediation string"
    # a quantum-vulnerable row's fix names the PQC migration target
    # quantum_safe False with quantum_vulnerable False is "broken today" (MD5, G-D3-6):
    # no PQC target
    qv = next(
        r for r in rows if r["quantum_safe"] is False and r.get("quantum_vulnerable")
    )
    assert qv["pqc_migration_target"]
    assert "post-quantum" in qv["suggested_fix"].lower()


def test_flagged_findings_carry_owasp_and_compliance_maps() -> None:
    """Legacy CbomResults OWASP/Compliance cards aggregate per-row maps.

    Weak / quantum-vulnerable / finding_codes rows must carry deterministic
    A02 + ISO27001 A.10 / NIST SC labels so the dashboard charts are not empty.
    Unflagged strong inventory rows must stay empty (no invented OWASP tags).
    """
    rows = _run()["results"]
    flagged = [
        r
        for r in rows
        if r.get("weak")
        or r.get("quantum_vulnerable")
        or (r.get("finding_codes") or [])
    ]
    assert flagged, "fixture must produce flagged crypto rows"

    owasp_label = "A02:2021 - Cryptographic Failures"
    iso_label = "ISO 27001 - A.10 Cryptography"
    nist_label = "NIST 800-53 - System and Communications Protection"

    for r in flagged:
        owasp = r["owasp_top_10"]
        compliance = r["compliance_controls"]
        assert isinstance(owasp, dict) and owasp, f"{r['title']}: empty owasp_top_10"
        assert isinstance(compliance, dict) and compliance, (
            f"{r['title']}: empty compliance_controls"
        )
        if r["algorithm_type"] == "library":  # a vulnerable dependency is A06, not A02
            assert owasp == {"VULNERABLE_AND_OUTDATED_COMPONENTS": "A06:2021 - Vulnerable and Outdated Components"}
            continue
        assert owasp.get("CRYPTOGRAPHIC_FAILURES") == owasp_label
        assert compliance.get("ISO27001_A10_CRYPTOGRAPHY") == iso_label
        assert compliance.get("NIST80053_SC") == nist_label

    strong_clean = [
        r
        for r in rows
        if not r.get("weak")
        and not r.get("quantum_vulnerable")
        and not (r.get("finding_codes") or [])
    ]
    assert strong_clean, "fixture must still have unflagged inventory rows"
    for r in strong_clean:
        assert r["owasp_top_10"] == {}, f"{r['title']}: unexpected OWASP on clean row"
        assert r["compliance_controls"] == {}, (
            f"{r['title']}: unexpected compliance on clean row"
        )


def _pin_clock(monkeypatch, moment: str) -> None:
    # the adapter imports ``utc_now`` by name, so the clock is pinned on its module
    import aibom.integrations.cbom_devsecshield as adapter

    monkeypatch.setattr(adapter, "utc_now", lambda: moment)


def test_adapter_is_deterministic(monkeypatch) -> None:
    """Identical input and scan time -> identical run-object (duration aside). The scan
    time seeds the serialNumber (one document per scan, #549 m4), so two unpinned runs
    either side of a second boundary differ there: the clock is pinned (CI flake,
    #554)."""
    from aibom.emit.identity import utc_now

    _pin_clock(monkeypatch, utc_now())
    a, b = _run(), _run()
    for run in (a, b):
        run.pop("duration_of_scan")
    assert a == b


def test_two_scan_times_are_two_documents(monkeypatch) -> None:
    """The same inventory scanned at two times gets two serialNumbers (#549 m4)."""
    _pin_clock(monkeypatch, "2026-12-04T10:00:00Z")
    first = _run()["cbom_json"]["serialNumber"]
    _pin_clock(monkeypatch, "2026-12-04T10:00:01Z")
    second = _run()["cbom_json"]["serialNumber"]
    assert first != second


def test_progress_callback_is_invoked_and_reaches_100() -> None:
    seen: list[int] = []
    scan_crypto_to_devsecshield(_FIXTURE, progress=lambda pct, msg: seen.append(pct))
    assert seen, "progress callback never fired"
    assert max(seen) == 100, "progress never reported completion"


def test_cert_in_cbom_carried_in_run_object() -> None:
    """Phase 1 durable E2E: worker entry must surface CERT-In CBOM compliance."""
    from aibom.compliance.cert_in.common import requirements_for

    run = _run()
    comp = run["cbom_compliance"]
    assert "cert_in_cbom" in comp, "cert_in_cbom dropped from adapter run-object"
    ci = comp["cert_in_cbom"]
    assert isinstance(ci, dict)
    reqs = ci.get("requirements") or []
    expected = requirements_for("cert_in_cbom")
    assert len(reqs) == len(expected) == 43
    by_id = {r["id"]: r for r in reqs}
    # pre-staging QA 3, Q2-04: the algorithms carry OIDs where their identity pins one
    # (counted); a protocol has none to carry
    assert by_id["T9-Algorithms-OID"]["verdict"] == "pass"
    assert "none is invented" in by_id["T9-Algorithms-OID"]["evidence"]
    assert by_id["T9-Protocols-OID"]["verdict"] == "not_bom_evidenceable"
    assert "nist_800_57" in comp, "peer CBOM framework dropped when CERT-In present"
