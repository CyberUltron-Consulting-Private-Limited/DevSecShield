"""Tables of "Scan new assets automatically" (D-NEWASSET): the team's policy, and one signal per new asset.

Common rules (``backend/new_models.py`` CBOM block): ``team_id`` (FK ``team.id`` ON DELETE CASCADE), naive UTC times,
``row_version`` makes a stale form a 409.  A signal names its inventory target and its collection source with plain ints
(no foreign keys), so it outlives what it names and still says what happened to it.  The rules live in
``new_assets.py``.
"""
from __future__ import annotations

import datetime

from sqlalchemy import Index, UniqueConstraint
from sqlmodel import JSON, Column, DateTime, Field, SQLModel

from backend.new_models import _cbom_utcnow


class CbomNewAssetPolicy(SQLModel, table=True):
    """One row per team: which kinds of new asset start a collection run on their own, the coalescing window, the
    daily caps and their counters (``cap_day`` is a date in the team's ``window_timezone``; credits are counted when a
    run is charged at Start).  The runs belong to ``owner_user_id``, the member who first saved it (or the admin who
    saved it after that member left the team)."""
    __tablename__ = "cbomnewassetpolicy"
    id: int | None = Field(default=None, primary_key=True)
    team_id: int = Field(foreign_key="team.id", index=True, unique=True, ondelete="CASCADE")
    owner_user_id: int
    updated_by_user_id: int | None = Field(default=None)
    enabled: bool = Field(default=False)
    kinds: list | None = Field(default_factory=list, sa_column=Column(JSON))  # inventory_host | cmdb_source | host_agent
    coalesce_minutes: int = Field(default=15)  # one automatic run per source in this many minutes
    daily_run_cap: int = Field(default=20)
    daily_credit_cap_c: int = Field(default=5000)  # centi-credits
    soc_ack_by: int | None = Field(default=None)  # network ranges need the SOC agreement, kept with the policy
    soc_ack_at: datetime.datetime | None = Field(default=None, sa_type=DateTime)
    cap_day: str | None = Field(default=None, max_length=10)  # YYYY-MM-DD the two counters below are for
    day_runs: int = Field(default=0)
    day_credits_c: int = Field(default=0)
    row_version: int = Field(default=1)
    created_at: datetime.datetime | None = Field(default_factory=_cbom_utcnow, sa_type=DateTime)
    last_updated: datetime.datetime | None = Field(default_factory=_cbom_utcnow, sa_type=DateTime)


class CbomNewAssetSignal(SQLModel, table=True):
    """One new asset a discovery path found while the team's policy had its kind on: ``inv:<inventory target id>``
    (a fleet host) or ``src:<collection source id>`` (a source a CMDB import or an agent enrollment created).

    ``status``: ``pending`` (waiting for its source: not assigned yet, busy, or inside the coalescing window),
    ``queued`` (``run_id`` is the automatic run that collects it), ``covered`` (another run collected its source
    after it was found) or ``skipped`` (``reason_code`` / ``reason`` say why).  ``ready_at``: when its source could
    first collect it."""
    __tablename__ = "cbomnewassetsignal"
    __table_args__ = (
        UniqueConstraint("team_id", "kind", "asset_key", name="uq_cbomnewassetsignal_team_kind_key"),
        Index("ix_cbomnewassetsignal_team_status", "team_id", "status"),
    )
    id: int | None = Field(default=None, primary_key=True)
    team_id: int = Field(foreign_key="team.id", ondelete="CASCADE")
    kind: str = Field(max_length=16)
    asset_key: str = Field(max_length=64)
    asset_label: str | None = Field(default=None, max_length=255)
    target_id: int | None = Field(default=None)
    source_id: int | None = Field(default=None, index=True)
    status: str = Field(default="pending", max_length=12)
    reason_code: str | None = Field(default=None, max_length=32)
    reason: str | None = Field(default=None, max_length=400)
    run_id: int | None = Field(default=None, index=True)
    window_start: datetime.datetime | None = Field(default=None, sa_type=DateTime)
    detected_at: datetime.datetime | None = Field(default_factory=_cbom_utcnow, sa_type=DateTime)
    ready_at: datetime.datetime | None = Field(default=None, sa_type=DateTime)
    decided_at: datetime.datetime | None = Field(default=None, sa_type=DateTime)


NEW_ASSET_MODELS = (CbomNewAssetSignal, CbomNewAssetPolicy)
