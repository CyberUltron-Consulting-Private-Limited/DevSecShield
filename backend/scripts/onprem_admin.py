"""First administrator of an on-prem install: creates it and prints a single-use "choose your password" link.

    python -m backend.scripts.onprem_admin create --email E --first-name F --last-name L [--credits N]
    python -m backend.scripts.onprem_admin link --email E

``create`` works once, while no administrator (superuser) exists; it mirrors POST /admin/create_admin_user (a team, the
superuser, an admin membership) but prints the link instead of mailing it. ``link`` prints a new link for an existing
account and revokes every older token of it. Stdout carries ONLY the link (an installer captures it); messages go to
stderr. No password is ever chosen, printed, logged or read from argv: the account's stored password is a random one
nobody knows, and the account must choose its own through the link (SET_PASSWORD_LINK_TTL, 7 days).
The link base is CBOM_PUBLIC_APP_URL, which must be an https:// URL (otherwise the link would point at the hosted
service). Exit codes: 0 done, 2 bad input or configuration, 3 an administrator or the account already exists, 4 no such
account.
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys

from backend.get_db import get_db

DEFAULT_CREDITS = 100_000


def _err(message: str) -> None:
    print(message, file=sys.stderr)


def _public_url_problem() -> str | None:
    url = (os.environ.get("CBOM_PUBLIC_APP_URL") or "").strip()
    if not url.startswith("https://") or len(url) <= len("https://"):
        return "CBOM_PUBLIC_APP_URL must be set to the https:// address of this install"
    return None


def _email(raw: str) -> str | None:
    from backend.utilities.auth.auth_schema import clean_email
    from backend.utilities.auth.auth_utils import normalise_email

    try:
        return clean_email(normalise_email(raw))
    except ValueError:
        return None


def _link(email: str, version: int) -> str:
    from backend.utilities.auth.auth_utils import SET_PASSWORD_LINK_TTL, create_password_change_token
    from backend.utilities.auth.email import set_password_link

    return set_password_link(create_password_change_token(email, version, expires=SET_PASSWORD_LINK_TTL))


def cmd_create(args: argparse.Namespace) -> int:
    from sqlmodel import Session, select

    from backend.new_models import Team, TeamMembership, User
    from backend.utilities.auth.auth_utils import get_hashed_password, user_by_email

    email = _email(args.email)
    if email is None:
        _err("enter a valid email address")
        return 2
    if args.credits < 0:
        _err("--credits must not be negative")
        return 2
    password = get_hashed_password(secrets.token_urlsafe(32))  # nobody knows it: the link sets the real one
    with Session(get_db()) as session:
        if session.exec(select(User.id).where(User.is_superuser == True)).first() is not None:  # noqa: E712
            _err("an administrator already exists; use: link --email <address>")
            return 3
        if user_by_email(session, email) is not None:
            _err(f"an account {email} already exists; use: link --email <address>")
            return 3
        team = Team(name=f"{args.first_name}'s Default Team", description=f"Default team for {args.first_name}",
                    credit_balance=args.credits)
        session.add(team)
        session.flush()
        user = User(email=email, password=password, first_name=args.first_name, last_name=args.last_name,
                    profile_photo=None, is_superuser=True, must_change_password=True, session_active=False,
                    default_team_id=team.id)
        session.add(user)
        session.flush()
        session.add(TeamMembership(team_id=team.id, user_id=user.id, role="admin"))
        session.commit()
        team_id, version = team.id, user.token_version or 0
    print(_link(email, version))
    _err(f"created administrator {email} (team {team_id})")
    return 0


def cmd_link(args: argparse.Namespace) -> int:
    from sqlmodel import Session

    from backend.utilities.auth.auth_utils import user_by_email

    email = _email(args.email)
    if email is None:
        _err("enter a valid email address")
        return 2
    with Session(get_db()) as session:
        user = user_by_email(session, email)
        if user is None:
            _err(f"no account {email}")
            return 4
        user.must_change_password = True
        user.token_version = (user.token_version or 0) + 1  # revokes every older token of the account
        session.add(user)
        session.commit()
        stored_email, version = user.email, user.token_version
    print(_link(stored_email, version))
    _err(f"new set-password link for {stored_email}; older links and sessions are revoked")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.scripts.onprem_admin",
                                     description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="create the first administrator and print its set-password link")
    create.add_argument("--email", required=True)
    create.add_argument("--first-name", required=True)
    create.add_argument("--last-name", required=True)
    create.add_argument("--credits", type=int, default=DEFAULT_CREDITS,
                        help=f"credits of the administrator's team (default {DEFAULT_CREDITS})")
    link = commands.add_parser("link", help="print a new set-password link for an account (revokes older ones)")
    link.add_argument("--email", required=True)
    args = parser.parse_args(argv)
    problem = _public_url_problem()
    if problem:
        _err(problem)
        return 2
    return cmd_create(args) if args.command == "create" else cmd_link(args)


if __name__ == "__main__":
    sys.exit(main())
