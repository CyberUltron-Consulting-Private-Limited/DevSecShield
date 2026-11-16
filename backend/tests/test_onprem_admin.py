"""First-administrator CLI of the on-prem kit (python -m backend.scripts.onprem_admin), on SQLite.

Run:
    cd backend && PYTHONPATH=.. JWT_SECRET_KEY=t JWT_REFRESH_SECRET_KEY=r PG_USER=ci PG_USER_PASS=ci PG_DB=ci \
      python -m pytest tests/test_onprem_admin.py -q -p no:cacheprovider
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
os.environ.setdefault("JWT_SECRET_KEY", "onprem-admin-test-access-secret")
os.environ.setdefault("JWT_REFRESH_SECRET_KEY", "onprem-admin-test-refresh-secret")

from sqlmodel import Session, SQLModel, create_engine, select  # noqa: E402

from backend.new_models import Team, TeamMembership, User  # noqa: E402
from backend.scripts import onprem_admin  # noqa: E402
from backend.utilities.auth import auth_utils  # noqa: E402

APP_URL = "https://dss.example.internal"
CREATE = ["create", "--email", " Admin@Example.Internal ", "--first-name", "Ada", "--last-name", "Admin"]


@pytest.fixture()
def engine(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'onprem.db'}", connect_args={"check_same_thread": False})
    SQLModel.metadata.create_all(engine)
    monkeypatch.setattr(onprem_admin, "get_db", lambda: engine)
    monkeypatch.setenv("CBOM_PUBLIC_APP_URL", APP_URL + "/")
    return engine


def _token(link: str) -> str:
    prefix = APP_URL + "/set_password#"
    assert link.startswith(prefix), link
    return link[len(prefix):]


def _user(engine) -> User:
    with Session(engine) as s:
        return s.exec(select(User).where(User.email == "admin@example.internal")).one()


def test_create_makes_a_superuser_team_membership_and_credits(engine, capsys):
    assert onprem_admin.main(CREATE + ["--credits", "250"]) == 0
    out, err = capsys.readouterr()
    lines = out.splitlines()
    assert len(lines) == 1
    user = _user(engine)
    assert user.is_superuser is True
    assert user.must_change_password is True
    assert user.session_active is False
    assert user.first_name == "Ada" and user.last_name == "Admin"
    with Session(engine) as s:
        team = s.get(Team, user.default_team_id)
        membership = s.exec(select(TeamMembership).where(TeamMembership.user_id == user.id)).one()
    assert team.name == "Ada's Default Team"
    assert team.credit_balance == 250
    assert (membership.team_id, membership.role) == (team.id, "admin")
    claims = auth_utils.password_change_claims(_token(lines[0]))
    assert claims["sub"] == "admin@example.internal"
    assert claims["ver"] == (user.token_version or 0)
    assert f"created administrator admin@example.internal (team {team.id})" in err
    assert user.password not in out and user.password not in err


def test_default_credits(engine, capsys):
    assert onprem_admin.main(CREATE) == 0
    with Session(engine) as s:
        assert s.get(Team, _user(engine).default_team_id).credit_balance == 100000


def test_second_create_exits_3_and_prints_nothing(engine, capsys):
    assert onprem_admin.main(CREATE) == 0
    capsys.readouterr()
    other = ["create", "--email", "second@example.internal", "--first-name", "B", "--last-name", "C"]
    assert onprem_admin.main(other) == 3
    out, err = capsys.readouterr()
    assert out == ""
    assert "an administrator already exists; use: link --email <address>" in err
    with Session(engine) as s:
        assert len(s.exec(select(User)).all()) == 1


def test_link_bumps_token_version_and_revokes_the_old_link(engine, capsys):
    assert onprem_admin.main(CREATE) == 0
    old = _token(capsys.readouterr().out.strip())
    with Session(engine) as s:  # the administrator chose a password meanwhile
        user = s.exec(select(User)).one()
        user.must_change_password = False
        s.add(user)
        s.commit()
    assert onprem_admin.main(["link", "--email", "ADMIN@example.internal"]) == 0
    out, _err = capsys.readouterr()
    user = _user(engine)
    assert user.token_version == 1
    assert user.must_change_password is True
    assert auth_utils.password_change_claims(old)["ver"] != user.token_version
    new_claims = auth_utils.password_change_claims(_token(out.strip()))
    assert (new_claims["sub"], new_claims["ver"]) == ("admin@example.internal", 1)


def test_link_for_an_unknown_user_exits_4(engine, capsys):
    assert onprem_admin.main(["link", "--email", "nobody@example.internal"]) == 4
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("url", [None, "", "http://dss.example.internal", "dss.example.internal"])
def test_refuses_without_an_https_public_url(engine, capsys, monkeypatch, url):
    if url is None:
        monkeypatch.delenv("CBOM_PUBLIC_APP_URL", raising=False)
    else:
        monkeypatch.setenv("CBOM_PUBLIC_APP_URL", url)
    assert onprem_admin.main(CREATE) == 2
    assert onprem_admin.main(["link", "--email", "admin@example.internal"]) == 2
    out, err = capsys.readouterr()
    assert out == ""
    assert "CBOM_PUBLIC_APP_URL" in err
    with Session(engine) as s:
        assert s.exec(select(User)).all() == []


def test_refuses_an_invalid_email(engine, capsys):
    assert onprem_admin.main(["create", "--email", "not-an-address", "--first-name", "A", "--last-name", "B"]) == 2
    assert capsys.readouterr().out == ""


def test_module_runs_from_the_namespace_package():
    env = {**os.environ, "PYTHONPATH": str(_REPO_ROOT)}
    proc = subprocess.run([sys.executable, "-m", "backend.scripts.onprem_admin", "--help"], cwd=_REPO_ROOT, env=env,
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stderr
    assert "create" in proc.stdout and "link" in proc.stdout
