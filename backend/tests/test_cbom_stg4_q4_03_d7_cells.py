"""Staging QA stg4 Q4-03 remainder: D7 broke the Service cell mid-word ("starttls-post / gres") and printed a load
balancer listener ARN on about six lines. The service reads "STARTTLS postgres" (wrapping at its space, as the STARTTLS
table prints it); a long ARN is shortened in the middle in the register and listed whole under "Full resource ids"."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_cbom_d7_d8_network_certs import D7, _squash, _text, engine, view  # noqa: E402,F401

from backend.utilities.pdf import cbom_network_tls_pdf as NT  # noqa: E402

LISTENER = ("arn:aws:elasticloadbalancing:ap-south-1:935951870001:listener/app/aimesh-ALB/8925f98f56e7adf2/"
            "ba1a7f921aa23de8")


def test_a_long_arn_keeps_service_type_name_and_last_id() -> None:
    assert NT.short_arn(LISTENER) == ("arn:aws:elasticloadbalancing:ap-south-1:935951870001:listener/app/aimesh-ALB/"
                                      "…/ba1a7f921aa23de8")
    bucket = "arn:aws:s3:::proxy-platform-logs-cold-935951870001"
    assert NT.short_arn(bucket) == bucket  # nothing to elide: a bucket ARN is its name
    short = "arn:aws:acm:ap-south-1:1:certificate/ab"
    assert NT.short_arn(short) == short  # short enough: unchanged
    assert NT.short_arn("10.232.0.20:5432") == "10.232.0.20:5432"


def test_arns_of_different_accounts_or_regions_never_read_the_same() -> None:
    """PR #557 review m2: two CloudFront distributions with one id in two accounts printed the same Location."""
    ids = [LISTENER, LISTENER.replace("935951870001", "111122223333"), LISTENER.replace("ap-south-1", "eu-west-1"),
           "arn:aws:cloudfront::444455556666:distribution/E3GA6W1ZM687LP/origin/a/b/c",
           "arn:aws:cloudfront::111122223333:distribution/E3GA6W1ZM687LP/origin/a/b/c"]
    shown = [NT.short_arn(i) for i in ids]
    assert len(set(shown)) == len(ids), shown
    for full, short in zip(ids, shown):
        assert short.split(":")[3:5] == full.split(":")[3:5]  # region and account kept


def test_the_service_cell_never_breaks_mid_word(view) -> None:  # noqa: F811
    model = D7._scoped(view)[1]
    services = [e.service for e in model.tls]
    assert any(s.startswith("starttls-") for s in services)
    text = _text(D7.build_pdf(view))
    for service in services:
        if service.startswith("starttls-"):
            assert service not in text, service
            assert _squash("STARTTLS " + service.split("-", 1)[1]) in _squash(text)
