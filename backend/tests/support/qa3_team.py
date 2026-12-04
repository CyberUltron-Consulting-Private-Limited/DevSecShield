"""The pre-staging QA 3 team (``qa/local3/scripts/server_local3.py``, 1 Dec 2026) as a test fixture: real models on
SQLite, every asset judged by the real classifier (``jobs.asset_rows``), every run written to the estate and the
register by the real ``drift.record_run_drift``, and a source deleted through the real ``removal.remove_source``.

Runs of team 1 (newest last):

* ``every``: a legacy DMZ appliance (TLS 1.0 / SSLv3, 3DES) read by a source that is deleted afterwards, and a Linux
  web server;
* ``aws``: two IAM roles over ONE AWS account (staging run #57: ``support.two_aws_roles``), 229 assets each;
* ``partial``: a Linux fleet read (TLS endpoint, its self-signed certificate, an SSH host key) and a Kubernetes source
  that failed with ``auth_failed`` (one coverage row);
* ``failed``: a database source that could not be reached (no row).

Staging QA round 3 lane q1 (3 Dec 2026, ``qa/stg3/q1``) adds two optional runs (``STG3_RUNS``), not in the default set:

* ``cmdb``: a CMDB-imported Linux source with hundreds of assets (staging "CMDB payments production": 300 SSH host
  keys here) read successfully;
* ``relapse``: the CMDB source AND the Linux fleet of ``partial`` fail on their next attempt (staging: 11 sources whose
  latest attempt failed after an earlier success). The views count them from their last completed collection; the
  estate marks their assets ``not_read``.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import sys
from pathlib import Path
from typing import Any

import sqlalchemy as sa
from sqlmodel import Session, SQLModel, create_engine

_TESTS = Path(__file__).resolve().parents[1]
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))

from backend.new_models import (  # noqa: E402
    CbomCollectedAsset,
    CbomCollectionJob,
    CbomCollectionRun,
    CbomCollectionSource,
    Team,
    TeamMembership,
    User,
)

NOW = dt.datetime(2026, 12, 1, 12, 0)
TEAM = 1

LEGACY = {"type": "tls_endpoint", "target": "10.30.0.9", "location": "10.30.0.9:443", "name": "legacy dmz",
          "algorithm": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
          "facts": {"negotiated_version": "TLSv1.0", "negotiated_cipher": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
                    "versions": {"SSLv3": True, "TLSv1.0": True, "TLSv1.1": False, "TLSv1.2": False,
                                 "TLSv1.3": False},
                    "tls": True, "service": "tls", "mode": "full"}}
WEB = {"type": "tls_endpoint", "target": "10.40.0.5", "location": "10.40.0.5:443", "name": "HTTPS 10.40.0.5:443",
       "algorithm": "TLS_AES_256_GCM_SHA384",
       "facts": {"protocol_label": "HTTPS", "service": "tls", "mode": "full", "negotiated_version": "TLSv1.3",
                 "negotiated_cipher": "TLS_AES_256_GCM_SHA384", "negotiated_group": "X25519", "chain_length": 1,
                 "versions": {"TLSv1.2": True, "TLSv1.3": True}}}
K8S_GAP = {"type": "coverage", "target": "k8s-prod.bank.local", "location": "k8s-prod.bank.local:6443",
           "name": "Kubernetes API not read", "facts": {"reason": "auth_failed", "detail": "401 Unauthorized"}}


STG3_RUNS = ("every", "aws", "partial", "failed", "cmdb", "relapse")
CMDB_HOSTS = 300


def cmdb_assets(n: int = CMDB_HOSTS) -> list[dict[str, Any]]:
    from test_cbom_sources_as_results import HOST_KEY

    return [{**HOST_KEY, "target": f"10.50.{i // 250}.{i % 250}", "name": f"RSA host key {i}"} for i in range(n)]


class QA3Team:
    def __init__(self, path: Path, *, delete: bool = True, runs: tuple[str, ...] = ("every", "aws", "partial",
                                                                                     "failed")):
        self.engine = create_engine(f"sqlite:///{path}", connect_args={"check_same_thread": False, "timeout": 30})
        SQLModel.metadata.create_all(self.engine)
        self.sources: dict[str, int] = {}
        self.runs: dict[str, int] = {}
        self.clock = 0
        with Session(self.engine) as s:
            s.add(Team(id=TEAM, name="QA Bank", credit_balance=1000.0))
            s.commit()
            user = User(email="qa3@example.test", password="not-a-login", first_name="QA", last_name="Three",
                        profile_photo=None, session_active=True, default_team_id=TEAM)
            s.add(user)
            s.commit()
            s.refresh(user)
            self.user_id = int(user.id)  # type: ignore[arg-type]
            s.add(TeamMembership(team_id=TEAM, user_id=self.user_id, role="admin"))
            s.commit()
        if "every" in runs:
            self.run("every", "done", [("Legacy DMZ appliance", "appliance", "success", "ok", [LEGACY], None),
                                       ("Linux web server", "linux_servers", "success", "ok", [WEB], None)])
        if "aws" in runs:
            from support import two_aws_roles as AWS2

            def items(job: int) -> list[dict[str, Any]]:
                return [{k: v for k, v in it.items() if k != "job_id"} for it in AWS2.items() if it["job_id"] == job]

            self.run("aws", "done", [(AWS2.SOURCES[j][0], "aws_account", "success", "ok", items(j), None)
                                     for j in (520, 521)])
        if "partial" in runs:
            from test_cbom_sources_as_results import CERT, HOST_KEY, TLS

            self.run("partial", "partial", [
                ("Mumbai DC linux fleet", "linux_servers", "success", "ok", [TLS, CERT, HOST_KEY], None),
                ("Prod Kubernetes", "kubernetes", "failure", "failed", [K8S_GAP],
                 "auth_failed: 401 from the API server")])
        if "failed" in runs:
            self.run("failed", "failed", [("Core banking Oracle", "database", "failure", "failed", [],
                                           "unreachable: connection timed out")])
        if "cmdb" in runs:
            self.run("cmdb", "done", [("CMDB payments production", "linux_servers", "success", "ok", cmdb_assets(),
                                       None)])
        if "relapse" in runs:
            groups = [("CMDB payments production", "linux_servers", "failure", "failed", [], "host_key_changed")]
            if "partial" in runs:
                groups.append(("Mumbai DC linux fleet", "linux_servers", "failure", "failed", [],
                               "unreachable: connection timed out"))
            self.run("relapse", "failed", groups)
        if delete and "every" in runs:
            self.delete("Legacy DMZ appliance")

    def source(self, s: Session, name: str, kind: str) -> CbomCollectionSource:
        if name in self.sources:
            return s.get(CbomCollectionSource, self.sources[name])  # type: ignore[return-value]
        src = CbomCollectionSource(team_id=TEAM, owner_user_id=self.user_id, kind=kind, name=name,
                                   name_lower=name.lower(), config={}, last_test_status="passed",
                                   source_uid=hashlib.sha256(name.encode()).hexdigest()[:32])
        s.add(src)
        s.commit()
        s.refresh(src)
        self.sources[name] = int(src.id)  # type: ignore[arg-type]
        return src

    def run(self, label: str, status: str, groups: list[tuple]) -> int:
        """``groups``: (source name, kind, job status, outcome, assets, error)."""
        from backend.utilities.cbom_sources import drift as DRIFT
        from backend.utilities.cbom_sources import jobs as J

        self.clock += 1
        started = NOW - dt.timedelta(days=10 - self.clock)
        with Session(self.engine) as s:
            run = CbomCollectionRun(team_id=TEAM, owner_user_id=self.user_id, client_request_id=f"qa3-{label}",
                                    status=status, credits_charged_c=100 * len(groups), created_at=started,
                                    last_updated=started, finished_at=started + dt.timedelta(minutes=7),
                                    kb_version="kb", classifier_version="c")
            s.add(run)
            s.commit()
            s.refresh(run)
            for name, kind, jstat, outcome, assets, error in groups:
                src = self.source(s, name, kind)
                job = CbomCollectionJob(team_id=TEAM, run_id=run.id, source_id=src.id, kind="collect", status=jstat,
                                        outcome=outcome, attempts=1, created_at=started, claimed_at=started,
                                        finished_at=started + dt.timedelta(minutes=5), error=error,
                                        params={"source_uid": src.source_uid, "kind": src.kind,
                                                "source_name": src.name},
                                        result={"counts": {"ok": int(outcome == "ok"),
                                                           "partial": int(outcome == "partial"),
                                                           "failed": int(outcome == "failed"), "skipped": 0}})
                s.add(job)
                s.commit()
                s.refresh(job)
                rows, _rejected, _dups = J.asset_rows(job, assets, [], started + dt.timedelta(minutes=4))
                for r in rows:
                    s.add(CbomCollectedAsset(**r))
                job.asset_count = len(rows)
                s.add(job)
                s.commit()
            s.refresh(run)
            DRIFT.record_run_drift(s, run, run.finished_at)
            s.commit()
            self.runs[label] = int(run.id)  # type: ignore[arg-type]
            return int(run.id)  # type: ignore[arg-type]

    def delete(self, name: str) -> None:
        from backend.utilities.cbom_sources.removal import remove_source

        with Session(self.engine) as s:
            src = s.get(CbomCollectionSource, self.sources[name])
            remove_source(s, src, TEAM, NOW, actor_type="user", actor_id=self.user_id)
            s.commit()

    def count(self, sql: str, **params: Any) -> int:
        with Session(self.engine) as s:
            return int(s.execute(sa.text(sql), params).scalar_one())
