"""
©AngelaMos | 2026
test_accounts.py

Tests for what keeps the accounts safe

Each protection gets a request that it has to refuse and, where it would
be easy to refuse too much, one that it has to let through. The admin
command runs in the process of the test, on the same database.

Tests:
  Roles - no session, no answer; admin routes refuse analysts, the last admin stays one
  Own account - no admin deactivates or deletes themselves
  Guessing - an unknown name looks like a wrong password, attempts run out
  Sessions - a token ends, and a deactivated account gets no new one
  Admin command - the rules of a registration, the way back in, and one line
    if the database is gone

Connects to:
  endpoint.py - checks the session on every route and the role on admin routes
  routes/__init__.py - API_PREFIX, below which every route is asked
  admin_ctrl.py, auth_ctrl.py - the rules under test
  auth.py - password checks and the age of a token
  cli.py - runs "flask admin create"
"""

import re
from collections.abc import Callable
from datetime import datetime, timedelta, UTC
from typing import Any

import pytest
from click.testing import Result
from flask import Flask
from pwdlib.hashers.argon2 import Argon2Hasher
from pymongo.errors import ServerSelectionTimeoutError

from app.config import settings
from app.core import auth
from app.models.User import User, UserRole
from app.routes import API_PREFIX
from tests.conftest import PASSWORD


NOBODY = "0" * 24


@pytest.fixture
def admin(sign_in) -> dict[str, str]:
    """
    Session of an admin
    """
    return sign_in("admin", UserRole.ADMIN)


def path_of(name: str, action: str = "") -> str:
    return f"/v1/admin/users/{User.find_by_username(name).id}{action}"


def test_only_signing_in_and_sending_events_works_without_a_session(
    app: Flask,
    client,
) -> None:
    answered = set()
    for route in app.url_map.iter_rules():
        path = re.sub("<.+?>", NOBODY, route.rule)
        if not path.startswith(API_PREFIX):
            continue
        for method in route.methods - {"HEAD", "OPTIONS"}:
            if client.open(path, method = method).status_code != 401:
                answered.add(f"{method} {path}")
    assert answered == {
        "POST /v1/auth/register",
        "POST /v1/auth/login",
        "POST /v1/logs/ingest",
    }


@pytest.mark.parametrize(
    ("method",
     "path"),
    [
        ("GET",
         "users"),
        ("GET",
         f"users/{NOBODY}"),
        ("PATCH",
         f"users/{NOBODY}/role"),
        ("POST",
         f"users/{NOBODY}/deactivate"),
        ("POST",
         f"users/{NOBODY}/activate"),
        ("DELETE",
         f"users/{NOBODY}"),
    ],
)
def test_only_admins_manage_accounts(
    method: str,
    path: str,
    client,
    analyst,
    admin,
) -> None:
    def ask(session: dict[str, str]) -> int:
        body = {"role": "admin"} if method == "PATCH" else None
        return client.open(
            f"/v1/admin/{path}",
            method = method,
            json = body,
            headers = session,
        ).status_code

    assert ask(analyst) == 403
    assert ask({}) == 401
    assert ask(admin) == (200 if path == "users" else 404)


def test_the_last_admin_stays_an_admin(client, admin, sign_in) -> None:
    def give_up() -> int:
        return client.patch(
            path_of("admin",
                    "/role"),
            json = {
                "role": "analyst"
            },
            headers = admin,
        ).status_code

    sign_in("retired", UserRole.ADMIN)
    User.find_by_username("retired").deactivate()
    assert give_up() == 403
    assert User.find_by_username("admin").role == UserRole.ADMIN

    sign_in("successor", UserRole.ADMIN)
    assert give_up() == 200
    assert User.find_by_username("admin").role == UserRole.ANALYST


def test_an_admin_cannot_lock_themselves_out(client, admin, sign_in) -> None:
    sign_in("other", UserRole.ADMIN)
    own, other = path_of("admin"), path_of("other")

    assert client.post(f"{own}/deactivate", headers = admin).status_code == 403
    assert client.delete(own, headers = admin).status_code == 403
    assert User.find_by_username("admin").is_active

    assert client.post(f"{other}/deactivate", headers = admin).status_code == 200
    assert client.delete(other, headers = admin).status_code == 200
    assert User.find_by_username("other") is None


def test_asking_for_a_status_that_is_already_there_is_no_error(
    client,
    admin,
    analyst,
) -> None:
    for action, is_active in (("activate", True), ("deactivate", False)):
        for _ in range(2):
            answer = client.post(path_of("analyst", f"/{action}"), headers = admin)
            assert answer.status_code == 200
            assert answer.get_json()["is_active"] is is_active


def log_in(client, username: str, password: str = PASSWORD) -> Any:
    credentials = {"username": username, "password": password}
    return client.post("/v1/auth/login", json = credentials)


@pytest.mark.parametrize(
    "password",
    ["wrong",
     "",
     "x" * 5_000,
     "\0",
     "half a character \ud800"],
)
def test_a_failed_sign_in_does_not_tell_if_the_account_exists(
    password: str,
    client,
    analyst,
) -> None:
    known = log_in(client, "analyst", password)
    unknown = log_in(client, "nobody", password)
    assert known.status_code == unknown.status_code < 500
    assert known.get_json() == unknown.get_json()


def test_text_without_an_encoding_is_only_a_wrong_password() -> None:
    known = auth.hash_password(PASSWORD)
    for stored in (known, None):
        assert auth.verify_password_timing_safe("\ud800", stored) == (False, None)


def test_an_unknown_name_takes_as_much_work_as_a_known_one(
    client,
    analyst,
    monkeypatch,
) -> None:
    verify = Argon2Hasher.verify
    checked = []

    def count(*args: Any) -> bool:
        checked.append(args)
        return verify(*args)

    monkeypatch.setattr(Argon2Hasher, "verify", count)
    work = []
    for name in ("analyst", "nobody"):
        checked.clear()
        assert log_in(client, name, "wrong").status_code == 401
        work.append(len(checked))
    assert work == [1, 1]


def test_the_current_password_cannot_be_tried_without_end(client, analyst) -> None:
    def guess() -> int:
        change = {"current_password": "wrong", "username": "someone"}
        return client.patch("/v1/auth/me", json = change, headers = analyst).status_code

    assert [guess() for _ in range(11)] == [403] * 10 + [429]
    assert client.get("/v1/auth/me", headers = analyst).status_code == 200


def test_accounts_cannot_be_registered_without_end(client) -> None:
    codes = [client.post("/v1/auth/register", json = {}).status_code for _ in range(11)]
    assert codes == [422] * 10 + [429]


def test_a_deactivated_account_cannot_sign_in(client, analyst) -> None:
    assert log_in(client, "analyst").status_code == 200
    User.find_by_username("analyst").deactivate()

    refused = log_in(client, "analyst")
    assert refused.status_code == 401
    assert refused.get_json()["message"] == "Account is deactivated"


@pytest.mark.parametrize(
    ("minutes_left",
     "status"),
    [(5,
      200),
     (-5,
      401)],
)
def test_a_session_ends_after_a_day(
    minutes_left: int,
    status: int,
    client,
    analyst,
    monkeypatch,
) -> None:
    lifetime = timedelta(hours = settings.JWT_EXPIRATION_HOURS)
    signed_in_at = datetime.now(UTC) - lifetime + timedelta(minutes = minutes_left)

    class Yesterday(datetime):
        @classmethod
        def now(cls, _tz: Any = None) -> datetime:
            return signed_in_at

    with monkeypatch.context() as earlier:
        earlier.setattr(auth, "datetime", Yesterday)
        token = log_in(client, "analyst").get_json()["access_token"]

    session = {"Authorization": f"Bearer {token}"}
    assert client.get("/v1/auth/me", headers = session).status_code == status
    assert lifetime == timedelta(days = 1)


@pytest.fixture
def create_admin(app: Flask) -> Callable[..., Result]:
    """
    Run "flask admin create" with the given options
    """
    def _create_admin(typed: str = "", **options: str) -> Result:
        given = {"username": "root", "email": "root@example.com"} | options
        args = [part for name, value in given.items() for part in (f"--{name}", value)]
        return app.test_cli_runner().invoke(
            args = ["admin",
                    "create",
                    *args],
            input = typed,
        )

    return _create_admin


@pytest.mark.parametrize(
    ("option",
     "value"),
    [("password",
      "short"),
     ("username",
      "ab"),
     ("email",
      "nobody")],
)
def test_the_admin_command_has_the_rules_of_a_registration(
    option: str,
    value: str,
    create_admin,
) -> None:
    refused = create_admin(**{"password": PASSWORD} | {option: value})
    assert refused.exit_code == 1
    assert refused.output.startswith(f"Error: {option}: ")
    assert User.objects.count() == 0


@pytest.mark.parametrize("step", ["find_by_username", "create_user"])
def test_the_admin_command_says_in_one_line_that_the_database_is_gone(
    step: str,
    create_admin,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*_: Any, **__: Any) -> None:
        raise ServerSelectionTimeoutError("a description of 60 lines")

    monkeypatch.setattr(User, step, fail)
    refused = create_admin(password = PASSWORD)
    assert refused.exit_code == 1
    assert refused.output == "Error: The database cannot be reached\n"


def test_the_admin_command_creates_an_account_that_can_sign_in(
    client,
    create_admin,
) -> None:
    created = create_admin(typed = f"{PASSWORD}\n{PASSWORD}\n")
    assert created.exit_code == 0, created.output
    assert "Admin account 'root' created successfully." in created.output

    assert log_in(client, "root").status_code == 200
    assert User.find_by_username("root").role == UserRole.ADMIN


def test_the_admin_command_lets_a_locked_out_admin_back_in(
    client,
    sign_in,
    create_admin,
) -> None:
    sign_in("root", UserRole.ADMIN)
    User.find_by_username("root").deactivate()
    assert log_in(client, "root").status_code == 401

    done = create_admin(password = PASSWORD.upper())
    assert done.exit_code == 0
    assert "reactivated" in done.output
    assert "The password stays the same" in done.output
    assert log_in(client, "root").status_code == 200

    assert "already an admin" in create_admin().output


@pytest.mark.parametrize(
    ("stored",
     "typed"),
    [
        ("analyst@example.com",
         "analyst@example.com"),
        ("analyst@example.com",
         "analyst@EXAMPLE.com"),
        ("analyst@EXAMPLE.com",
         "analyst@EXAMPLE.com"),
    ],
    ids = ["the same",
           "typed in capitals",
           "stored in capitals"],
)
def test_the_admin_command_promotes_the_account_of_an_address(
    stored: str,
    typed: str,
    sign_in,
    create_admin,
) -> None:
    sign_in("analyst")
    User.objects(username = "analyst").update(email = stored, is_active = False)

    done = create_admin(email = typed)
    assert "'analyst'" in done.output
    assert "reactivated and promoted to admin" in done.output
    analyst = User.find_by_username("analyst")
    assert (analyst.role, analyst.is_active) == (UserRole.ADMIN, True)
    assert User.objects.count() == 1


def test_the_admin_command_says_so_if_the_name_is_taken_in_the_meantime(
    sign_in,
    create_admin,
    monkeypatch,
) -> None:
    sign_in("root")
    for lookup in ("find_by_username", "find_by_email"):
        monkeypatch.setattr(User, lookup, lambda _: None)

    refused = create_admin(password = PASSWORD)
    assert refused.exit_code == 1
    assert refused.output == "Error: User already exists with these details\n"
