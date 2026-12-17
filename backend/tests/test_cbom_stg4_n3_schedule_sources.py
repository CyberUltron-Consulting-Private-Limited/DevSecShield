"""Staging QA stg4 N3: the schedules API accepted a missing or empty ``source_ids`` (schedules 5 and 6, "every source
of the ticked groups", every network range included). A schedule now names its sources: POST without them, or POST /
PATCH with an empty list, is a 422 with a clear message. A legacy all-source schedule can still be paused, resumed or
renamed; saving it with an empty list again is refused."""
from __future__ import annotations

import sys
from pathlib import Path

from sqlmodel import Session

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_cbom_sources_api as SOURCES_API  # noqa: E402
from test_cbom_sources_api import enroll_node, linux_body  # noqa: E402

from backend.new_models import CbomCollectionSchedule  # noqa: E402

globals().update(api=SOURCES_API.api, world=SOURCES_API.world)

SCHED = "/1/cbom/sources/schedules"
BASE = {"name": "nightly", "frequency": "daily", "time_of_day": "02:00", "include": {"servers": True}}
MESSAGE = "source_ids: choose at least one source to scan; a schedule never scans every source by default"


def _source(api) -> dict:
    node_id, _token, _ = enroll_node(api)
    r = api("POST", "/1/cbom/sources/items", json=linux_body(node_id=node_id, targets=["10.20.0.1"], window="any"))
    assert r.status_code == 201, r.text
    return r.json()["source"]


def test_a_schedule_without_sources_is_refused(api, world):
    _source(api)
    for body in (BASE, {**BASE, "source_ids": []}):
        r = api("POST", SCHED, json=body)
        assert r.status_code == 422 and r.json()["detail"] == MESSAGE, r.text
    assert api("GET", SCHED).json()["schedules"] == []


def test_an_edit_cannot_empty_the_sources(api, world):
    src = _source(api)
    made = api("POST", SCHED, json={**BASE, "source_ids": [src["id"]]})
    assert made.status_code == 201 and made.json()["schedule"]["source_ids"] == [src["id"]], made.text
    sched = made.json()["schedule"]
    r = api("PATCH", f"{SCHED}/{sched['id']}", json={"source_ids": [], "expected_version": sched["row_version"]})
    assert r.status_code == 422 and r.json()["detail"] == MESSAGE
    assert api("GET", SCHED).json()["schedules"][0]["source_ids"] == [src["id"]]


def test_a_legacy_all_source_schedule_can_be_paused_but_not_resaved_empty(api, world):
    engine, _ = world
    src = _source(api)
    sched = api("POST", SCHED, json={**BASE, "source_ids": [src["id"]]}).json()["schedule"]
    with Session(engine) as s:  # a schedule saved before N3, with no sources named
        row = s.get(CbomCollectionSchedule, sched["id"])
        row.source_ids = []
        s.add(row)
        s.commit()
    legacy = api("GET", SCHED).json()["schedules"][0]
    assert legacy["source_ids"] == []
    paused = api("PATCH", f"{SCHED}/{sched['id']}", json={"enabled": False, "expected_version": legacy["row_version"]})
    assert paused.status_code == 200 and paused.json()["schedule"]["enabled"] is False, paused.text
    again = api("PATCH", f"{SCHED}/{sched['id']}", json={**BASE, "source_ids": [],
                                                          "expected_version": paused.json()["schedule"]["row_version"]})
    assert again.status_code == 422 and again.json()["detail"] == MESSAGE
    picked = api("PATCH", f"{SCHED}/{sched['id']}", json={**BASE, "source_ids": [src["id"]],
                                                           "expected_version": paused.json()["schedule"]["row_version"]})
    assert picked.status_code == 200 and picked.json()["schedule"]["source_ids"] == [src["id"]]
