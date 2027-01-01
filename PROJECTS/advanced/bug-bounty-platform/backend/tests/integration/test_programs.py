"""
©AngelaMos | 2026
test_programs.py

Tests for what the owner of a program can do with it

They cover the program itself, its scope and its rewards. Who can see a
program is in test_program_visibility.py, and what a deletion takes along
in test_deletion.py.

Tests:
  A new program is a draft until its owner publishes it
  Lists show the start of the description, and a slug can be taken once
  Other users cannot change a program, nor an asset through their own program
  A severity has one bounty range in USD, and saving replaces all of them
  A range never ends below its minimum, also if its maximum was left out

Connects to:
  program/routes.py - the routes under test
  conftest.py - ProgramFactory, UserFactory and bearer
"""

from typing import Any

import pytest
from httpx import AsyncClient, Response
from sqlalchemy.ext.asyncio import AsyncSession

from config import PROGRAM_EXCERPT_LENGTH
from conftest import ProgramFactory, UserFactory, bearer
from program.Program import Program
from user.User import User


URL_PROGRAMS = "/v1/programs"
URL_MY_PROGRAMS = "/v1/programs/mine"

PROGRAM = {"name": "Acme", "slug": "acme"}
ASSET = {"asset_type": "api", "identifier": "api.acme.example"}
TIERS = [
    {
        "severity": "critical",
        "min_bounty": 100000,
        "max_bounty": 500000
    },
    {
        "severity": "low",
        "min_bounty": 5000,
        "max_bounty": 10000
    },
]


@pytest.fixture
async def owner(db_session: AsyncSession) -> User:
    """
    User who owns the program under test
    """
    return await UserFactory.create(db_session)


@pytest.fixture
async def program(db_session: AsyncSession, owner: User) -> Program:
    """
    Program that everybody can see
    """
    return await ProgramFactory.create(db_session, owner)


def slugs(response: Response) -> list[str]:
    """
    Slugs of the programs on a list page
    """
    return [item["slug"] for item in response.json()["items"]]


async def add_asset(client: AsyncClient, owner: User, program: Program) -> str:
    """
    Add an asset to a program and return its URL
    """
    url = f"{URL_PROGRAMS}/{program.id}/assets"
    response = await client.post(url, headers = bearer(owner), json = ASSET)
    assert response.status_code == 201
    return f"{url}/{response.json()['id']}"


@pytest.mark.asyncio
async def test_new_program_is_a_draft_until_its_owner_publishes_it(
    client: AsyncClient,
    owner: User,
):
    """
    The owner sees it at once, everybody else after it became active
    """
    created = await client.post(URL_PROGRAMS, headers = bearer(owner), json = PROGRAM)
    mine = await client.get(URL_MY_PROGRAMS, headers = bearer(owner))
    before = await client.get(URL_PROGRAMS)
    published = await client.patch(
        f"{URL_PROGRAMS}/{created.json()['id']}",
        headers = bearer(owner),
        json = {"status": "active"},
    )
    after = await client.get(URL_PROGRAMS)

    assert created.status_code == 201
    assert created.json()["status"] == "draft"
    assert published.status_code == 200
    assert slugs(mine) == ["acme"]
    assert slugs(before) == []
    assert slugs(after) == ["acme"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("description",
     "excerpt"),
    [
        (None,
         None),
        ("All our domains",
         "All our domains"),
        ("é" * (PROGRAM_EXCERPT_LENGTH + 1),
         "é" * PROGRAM_EXCERPT_LENGTH),
    ],
    ids = ["none",
           "short",
           "long"],
)
async def test_lists_show_the_start_of_the_description(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    program: Program,
    description: str | None,
    excerpt: str | None,
):
    """
    The cards of the program list have room for two lines of it
    """
    program.description = description
    await db_session.flush()

    public = await client.get(URL_PROGRAMS)
    mine = await client.get(URL_MY_PROGRAMS, headers = bearer(owner))

    for page in (public, mine):
        assert [item["excerpt"] for item in page.json()["items"]] == [excerpt]


@pytest.mark.asyncio
async def test_slug_can_be_taken_once(
    client: AsyncClient,
    test_user: User,
    program: Program,
):
    """
    The slug is the address of a program
    """
    response = await client.post(
        URL_PROGRAMS,
        headers = bearer(test_user),
        json = {
            "name": "Other",
            "slug": program.slug
        },
    )

    assert response.status_code == 409


@pytest.mark.asyncio
async def test_only_the_owner_can_change_a_program(
    client: AsyncClient,
    owner: User,
    test_user: User,
    program: Program,
):
    """
    Every route that writes refuses other users, although they can read the program
    """
    url = f"{URL_PROGRAMS}/{program.id}"
    asset_url = await add_asset(client, owner, program)
    headers = bearer(test_user)

    responses = [
        await client.patch(url,
                           headers = headers,
                           json = {"name": "Taken over"}),
        await client.post(f"{url}/assets",
                          headers = headers,
                          json = ASSET),
        await client.patch(asset_url,
                           headers = headers,
                           json = {"in_scope": False}),
        await client.delete(asset_url,
                            headers = headers),
        await client.put(f"{url}/rewards",
                         headers = headers,
                         json = TIERS),
        await client.delete(url,
                            headers = headers),
    ]

    assert {response.status_code for response in responses} == {403}


@pytest.mark.asyncio
async def test_owner_manages_the_scope(
    client: AsyncClient,
    owner: User,
    program: Program,
):
    """
    Assets can be added, changed and removed again
    """
    url = f"{URL_PROGRAMS}/{program.id}/assets"
    asset_url = await add_asset(client, owner, program)

    changed = await client.patch(
        asset_url,
        headers = bearer(owner),
        json = {"in_scope": False},
    )
    listed = await client.get(url)
    deleted = await client.delete(asset_url, headers = bearer(owner))
    empty = await client.get(url)

    assert changed.status_code == 200
    assert [asset["in_scope"] for asset in listed.json()] == [False]
    assert deleted.status_code == 204
    assert empty.json() == []


@pytest.mark.asyncio
async def test_asset_cannot_be_changed_through_another_program(
    client: AsyncClient,
    db_session: AsyncSession,
    owner: User,
    test_user: User,
    program: Program,
):
    """
    Owning a program gives no access to the assets of the others
    """
    own = await ProgramFactory.create(db_session, test_user, slug = "own")
    asset_url = await add_asset(client, owner, program)
    detour = asset_url.replace(str(program.id), str(own.id))

    changed = await client.patch(
        detour,
        headers = bearer(test_user),
        json = {"in_scope": False},
    )
    deleted = await client.delete(detour, headers = bearer(test_user))

    assert changed.status_code == 404
    assert deleted.status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "unclear",
    [
        [*TIERS,
         {
             **TIERS[0],
             "max_bounty": 900000
         }],
        [{
            **TIERS[0],
            "currency": "EUR"
        }],
        [{
            **TIERS[0],
            "currency": ""
        }],
        [{
            "severity": "low",
            "min_bounty": 5000,
            "max_bounty": 4999
        }],
        [{
            "severity": "low",
            "min_bounty": 5000
        }],
        [{
            "severity": "low",
            "min_bounty": 49.99,
            "max_bounty": 100
        }],
    ],
    ids = [
        "one severity twice",
        "another currency",
        "no currency",
        "maximum below the minimum",
        "minimum without a maximum",
        "part of a cent",
    ],
)
async def test_reward_tiers_leave_no_doubt_about_the_bounty(
    client: AsyncClient,
    owner: User,
    program: Program,
    unclear: list[dict[str,
                       Any]],
):
    """
    A severity has one range from low to high, in the currency that bounties have
    """
    url = f"{URL_PROGRAMS}/{program.id}/rewards"
    await client.put(url, headers = bearer(owner), json = TIERS)

    refused = await client.put(url, headers = bearer(owner), json = unclear)
    stored = await client.get(url)

    assert refused.status_code == 422
    assert len(stored.json()) == len(TIERS)
    assert {tier["currency"] for tier in stored.json()} == {"USD"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("sent",
     "stored"),
    [
        ({
            "min_bounty": 5000,
            "max_bounty": 5000
        },
         (5000,
          5000)),
        ({
            "max_bounty": 9950
        },
         (0,
          9950)),
        ({},
         (0,
          0)),
    ],
    ids = ["one amount",
           "no minimum",
           "neither"],
)
async def test_bounty_that_is_left_out_counts_as_nothing(
    client: AsyncClient,
    owner: User,
    program: Program,
    sent: dict[str,
               int],
    stored: tuple[int,
                  int],
):
    """
    Amounts come back to the cent
    """
    response = await client.put(
        f"{URL_PROGRAMS}/{program.id}/rewards",
        headers = bearer(owner),
        json = [{
            "severity": "low",
            **sent
        }],
    )

    [tier] = response.json()
    assert (tier["min_bounty"], tier["max_bounty"]) == stored


@pytest.mark.asyncio
async def test_saving_reward_tiers_replaces_the_old_ones(
    client: AsyncClient,
    owner: User,
    program: Program,
):
    """
    A tier that is not sent again is gone
    """
    url = f"{URL_PROGRAMS}/{program.id}/rewards"

    for tiers in (TIERS, TIERS[: 1]):
        saved = await client.put(url, headers = bearer(owner), json = tiers)
        listed = await client.get(url)

        assert saved.status_code == 200
        assert len(listed.json()) == len(tiers)
        for tier, stored in zip(tiers, saved.json(), strict = True):
            assert stored.items() >= tier.items()
