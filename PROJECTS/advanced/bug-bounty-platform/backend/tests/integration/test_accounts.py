"""
©AngelaMos | 2026
test_accounts.py

Tests for the rules that addresses and passwords follow everywhere

Sign-up, the admin routes and a password change all set an address or a
password. The rules are types in field_types.py, and these tests check
that no route gets around them.

Tests:
  ADMIN_EMAIL gives the admin role while nobody else has it
  Addresses that differ only by letter case are one account
  Weak passwords are refused, and outer spaces belong to a password
  The token of a deleted account gets a 401

Connects to:
  routes.py of user, auth and admin - the routes under test
  config.py, conftest.py - ADMIN_EMAIL for some tests, client and accounts
"""

import pytest
from httpx import AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from config import settings
from user.User import User


URL_USERS = "/v1/users"
URL_ADMIN_USERS = "/v1/admin/users"
URL_LOGIN = "/v1/auth/login"
URL_ME = "/v1/auth/me"
URL_CHANGE_PASSWORD = "/v1/auth/change-password"

ADMIN_EMAIL = "root@example.com"
PASSWORD = "ValidPass123"
SPACED_PASSWORD = " Passphrase 99 "
WEAK_PASSWORDS = ["Short1a", "alllowercase1", "ALLUPPERCASE1", "NoDigitInHere"]


async def register(
    client: AsyncClient,
    email: str,
    password: str = PASSWORD,
) -> Response:
    """
    Sign up through the public endpoint
    """
    return await client.post(
        URL_USERS,
        json = {
            "email": email,
            "password": password,
        },
    )


async def login(client: AsyncClient, email: str, password: str = PASSWORD) -> Response:
    """
    Sign in through the public endpoint
    """
    return await client.post(
        URL_LOGIN,
        data = {
            "username": email,
            "password": password,
        },
    )


@pytest.fixture
def admin_email(monkeypatch: pytest.MonkeyPatch) -> str:
    """
    Address configured to receive the first admin account
    """
    monkeypatch.setattr(settings, "ADMIN_EMAIL", ADMIN_EMAIL)
    return ADMIN_EMAIL


@pytest.mark.asyncio
async def test_first_account_with_the_admin_email_is_admin(
    client: AsyncClient,
    admin_email: str,
):
    """
    Registering the configured address creates the first admin
    """
    response = await register(client, admin_email)

    assert response.status_code == 201
    assert response.json()["role"] == "admin"


@pytest.mark.asyncio
async def test_admin_email_in_another_case_is_already_taken(
    client: AsyncClient,
    admin_email: str,
):
    """
    A case variant of the admin address is not a second admin account
    """
    await register(client, admin_email)

    response = await register(client, "Root@Example.com")

    assert response.status_code == 409


@pytest.mark.asyncio
async def test_admin_role_is_granted_only_while_there_is_no_admin(
    client: AsyncClient,
    admin_email: str,
    admin_user: User,
):
    """
    The configured address is an ordinary one once an admin exists
    """
    response = await register(client, admin_email)

    assert response.status_code == 201
    assert response.json()["role"] == "user"


@pytest.mark.asyncio
async def test_admin_cannot_create_a_case_variant_of_an_account(
    client: AsyncClient,
    admin_user: User,
    admin_auth_headers: dict[str,
                             str],
    test_user: User,
):
    """
    Admin user creation compares addresses without regard to case
    """
    response = await client.post(
        URL_ADMIN_USERS,
        headers = admin_auth_headers,
        json = {
            "email": test_user.email.upper(),
            "password": PASSWORD,
        },
    )

    assert response.status_code == 409


@pytest.mark.asyncio
async def test_admin_cannot_rename_an_account_to_a_case_variant_of_another(
    client: AsyncClient,
    admin_user: User,
    admin_auth_headers: dict[str,
                             str],
    test_user: User,
):
    """
    Admin user updates compare addresses without regard to case
    """
    response = await client.patch(
        f"{URL_ADMIN_USERS}/{test_user.id}",
        headers = admin_auth_headers,
        json = {"email": admin_user.email.upper()},
    )

    assert response.status_code == 409


@pytest.mark.asyncio
async def test_token_of_a_deleted_account_is_refused(
    client: AsyncClient,
    test_user: User,
    auth_headers: dict[str,
                       str],
    admin_auth_headers: dict[str,
                             str],
):
    """
    The frontend goes back to the login page on a 401 and stays put on a 404
    """
    await client.delete(
        f"{URL_ADMIN_USERS}/{test_user.id}",
        headers = admin_auth_headers,
    )

    response = await client.get(URL_ME, headers = auth_headers)

    assert response.status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize("weak", WEAK_PASSWORDS)
async def test_every_way_to_set_a_password_has_the_same_rules(
    client: AsyncClient,
    auth_headers: dict[str,
                       str],
    admin_auth_headers: dict[str,
                             str],
    weak: str,
):
    """
    Sign-up, an admin and a password change all refuse a weak password
    """
    sign_up = await register(client, "weak@example.com", weak)
    by_admin = await client.post(
        URL_ADMIN_USERS,
        headers = admin_auth_headers,
        json = {
            "email": "weak@example.com",
            "password": weak,
        },
    )
    change = await client.post(
        URL_CHANGE_PASSWORD,
        headers = auth_headers,
        json = {
            "current_password": "TestPass123",
            "new_password": weak,
        },
    )

    assert sign_up.status_code == 422
    assert by_admin.status_code == 422
    assert change.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "typed",
    [
        "Bob@Example.COM",
        "bob@example.com",
        " BOB@example.com ",
    ],
)
async def test_login_accepts_the_address_however_it_is_typed(
    client: AsyncClient,
    typed: str,
):
    """
    Login finds the account under any spelling sign-up would accept
    """
    await register(client, "Bob@Example.COM")

    assert (await login(client, typed)).status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("typed", ["bob", "bob@"])
async def test_login_with_a_malformed_address_is_a_wrong_login(
    client: AsyncClient,
    typed: str,
):
    """
    Text that is not an address gets the same answer as an unknown one
    """
    malformed = await login(client, typed)
    unknown = await login(client, "nobody@example.com")

    assert malformed.status_code == 401
    assert malformed.json() == unknown.json()


@pytest.mark.asyncio
async def test_password_with_outer_spaces_works_after_sign_up(client: AsyncClient):
    """
    Spaces around a password are part of it
    """
    await register(client, "space@example.com", SPACED_PASSWORD)

    exact = await login(client, "space@example.com", SPACED_PASSWORD)
    trimmed = await login(client, "space@example.com", SPACED_PASSWORD.strip())

    assert exact.status_code == 200
    assert trimmed.status_code == 401


@pytest.mark.asyncio
async def test_password_with_outer_spaces_works_when_an_admin_sets_it(
    client: AsyncClient,
    admin_user: User,
    admin_auth_headers: dict[str,
                             str],
):
    """
    Admin user creation stores the password exactly as typed
    """
    await client.post(
        URL_ADMIN_USERS,
        headers = admin_auth_headers,
        json = {
            "email": "space@example.com",
            "password": SPACED_PASSWORD,
        },
    )

    response = await login(client, "space@example.com", SPACED_PASSWORD)

    assert response.status_code == 200


@pytest.mark.asyncio
async def test_password_with_outer_spaces_works_after_a_change(
    client: AsyncClient,
    db_session: AsyncSession,
    test_user: User,
    auth_headers: dict[str,
                       str],
):
    """
    Changing the password stores it exactly as typed
    """
    await client.post(
        URL_CHANGE_PASSWORD,
        headers = auth_headers,
        json = {
            "current_password": "TestPass123",
            "new_password": SPACED_PASSWORD,
        },
    )

    response = await login(client, test_user.email, SPACED_PASSWORD)

    assert response.status_code == 200
