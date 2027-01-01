"""
©AngelaMos | 2026
test_user_repository.py

Tests for what an operator can do with an account

No route leads here. "Turning an Account Off" in learn/02-ARCHITECTURE.md has
the command for a running stack, which runs here on the database of the tests.

Tests:
  delete() - the scans and results of the account go with it, and no others
  update_active_status(), delete() - say if there is no such account
  learn/02-ARCHITECTURE.md - its command, and the other line it offers

Connects to:
  user_repository.py - the functions under test
  Scan.py - the relationship between an account and its scans
  compose.yml - has the name of the container
  conftest.py - client and two accounts
"""

import re
import runpy
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from core.database import SessionLocal
from models.Scan import Scan
from models.TestResult import TestResult as StoredResult
from models.User import User
from repositories.user_repository import UserRepository
from tests.accounts import NEIGHBOR, OWNER
from tests.fake_target import FakeTarget, answer


PROJECT = Path(__file__).resolve().parents[2]
COMMAND = re.compile(
    r"docker exec -i (\S+) python - \S+ <<'EOF'\n(.+?)EOF\n",
    re.DOTALL
)
TURN_OFF = "UserRepository.update_active_status(db, user.id, is_active=False)"
NO_SUCH_USER = 999


def test_deleted_account_takes_its_scans_along(
    client: TestClient,
    account: dict[str,
                  str],
    neighbor: dict[str,
                   str],
    target: FakeTarget,
) -> None:
    target.handler = answer(401)
    for user in (account, neighbor):
        client.post(
            "/scans/",
            headers = user,
            json = {
                "target_url": "http://target.test/",
                "tests_to_run": ["auth",
                                 "idor"]
            },
        )

    with SessionLocal() as db:
        owner = UserRepository.get_by_email(db, OWNER["email"])

        assert UserRepository.delete(db, owner.id)

        assert [user.email for user in db.query(User)] == [NEIGHBOR["email"]]
        assert db.query(Scan).count() == 1
        assert db.query(StoredResult).count() == 2


@pytest.mark.usefixtures("client")
def test_account_that_does_not_exist_is_neither_changed_nor_deleted() -> None:
    with SessionLocal() as db:
        assert UserRepository.update_active_status(db, NO_SUCH_USER, False) is None
        assert UserRepository.delete(db, NO_SUCH_USER) is False


@pytest.mark.parametrize(
    ("line",
     "other_line",
     "login"),
    [
        (TURN_OFF,
         TURN_OFF,
         403),
        (TURN_OFF,
         "UserRepository.delete(db, user.id)",
         401),
    ],
    ids = ["turn off",
           "delete"],
)
def test_command_of_the_lesson_locks_an_account_out(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    client: TestClient,
    account: dict[str,
                  str],
    line: str,
    other_line: str,
    login: int,
) -> None:
    section = (PROJECT / "learn" / "02-ARCHITECTURE.md").read_text()
    section = section.partition("\n### Turning an Account Off\n")[2]
    container, script = COMMAND.findall(section)[0]
    compose = yaml.safe_load((PROJECT / "compose.yml").read_text())

    assert container == compose["services"]["backend"]["container_name"]
    assert line in script
    assert other_line in section

    command = tmp_path / "command.py"
    command.write_text(script.replace(line, other_line))
    monkeypatch.setattr(sys, "argv", [str(command), OWNER["email"]])
    runpy.run_path(str(command))

    assert client.get("/scans/", headers = account).status_code == 401
    assert client.post("/auth/login", json = OWNER).status_code == login
