"""
©AngelaMos | 2026
test_pagination.py

Tests for the pages of every list

LISTS names each route that takes a page, and how many entries it returns
at a time. It is compared with the API document, so a new list fails a
test until it is in there. One admin owns the programs and has sent the
reports, so the same account finds entries in all of them. Each list has
one entry more than fits on a page.

Tests:
  Every route that takes a page is in the list
  Two pages have every entry once, with the newest first, a third has none
  Page numbers end where a PostgreSQL integer ends, sizes at 100

Connects to:
  repository.py of program, report and admin - the queries under test
  core/dependencies.py - PageNumber and PageSize
  conftest.py - client, factories and bearer
"""

from datetime import (
    UTC,
    datetime,
    timedelta,
)

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from config import COMMENTS_PER_PAGE, UserRole, settings
from conftest import ProgramFactory, ReportFactory, UserFactory, bearer
from report.Comment import Comment


Reader = tuple[dict[str, str], dict[str, str]]

SIZE = 2

LISTS = {
    "/v1/programs": SIZE,
    "/v1/programs/mine": SIZE,
    "/v1/reports": SIZE,
    "/v1/reports/inbox": SIZE,
    "/v1/reports/program/{program_id}": SIZE,
    "/v1/reports/{report_id}/comments": COMMENTS_PER_PAGE,
    "/v1/admin/programs": SIZE,
    "/v1/admin/reports": SIZE,
    "/v1/admin/users": SIZE,
}
LISTS_WITH_A_SIZE = [url for url, size in LISTS.items() if size == SIZE]

LAST_PAGE = 2**31 - 1

FIRST_DAY = datetime(2026, 1, 6, tzinfo = UTC)


@pytest.fixture
async def reader(db_session: AsyncSession) -> Reader:
    """
    Headers of the admin, and the IDs that some addresses need
    """
    admin = await UserFactory.create(db_session, role = UserRole.ADMIN)
    users = [admin] + [await UserFactory.create(db_session) for _ in range(SIZE)]
    programs = [
        await ProgramFactory.create(db_session,
                                    admin,
                                    slug = f"program-{number}")
        for number in range(SIZE + 1)
    ]
    reports = [
        await ReportFactory.create(db_session,
                                   programs[0],
                                   admin) for _ in range(SIZE + 1)
    ]
    comments = [
        Comment(report_id = reports[0].id,
                author_id = admin.id,
                content = "Thanks") for _ in range(COMMENTS_PER_PAGE + 1)
    ]
    db_session.add_all(comments)

    for entries in (users, programs, reports, comments):
        for number, entry in enumerate(entries):
            entry.created_at = FIRST_DAY + timedelta(days = number)
    await db_session.flush()

    ids = {"program_id": str(programs[0].id), "report_id": str(reports[0].id)}
    return bearer(admin), ids


def test_every_route_that_takes_a_page_is_covered(app: FastAPI):
    """
    A list that is not compared here may show an entry twice, or never
    """
    paths = app.openapi()["paths"]
    paged = {
        path
        for path, operations in paths.items()
        for parameter in operations.get("get", {}).get("parameters", [])
        if parameter["name"] == "page"
    }

    assert paged == LISTS.keys()


@pytest.mark.asyncio
@pytest.mark.parametrize("url", LISTS)
async def test_pages_have_every_entry_once_with_the_newest_first(
    client: AsyncClient,
    reader: Reader,
    url: str,
):
    """
    Whoever leafs through a list misses nothing and sees nothing twice
    """
    headers, ids = reader
    size = LISTS[url]

    entries = []
    for number, expected in ((1, size), (2, 1), (3, 0)):
        response = await client.get(
            url.format(**ids),
            headers = headers,
            params = {
                "page": number,
                "size": size
            },
        )
        page = response.json()
        assert len(page["items"]) == expected
        assert (page["page"], page["size"], page["total"]) == (number, size, size + 1)
        entries += page["items"]

    times = [entry["created_at"] for entry in entries]
    assert len({entry["id"] for entry in entries}) == size + 1
    assert times == sorted(times, reverse = True)


@pytest.mark.asyncio
@pytest.mark.parametrize("url", LISTS)
async def test_page_number_has_an_end(client: AsyncClient, reader: Reader, url: str):
    """
    Pages after the last one are empty, up to a number the database can still skip to
    """
    headers, ids = reader

    answers = {}
    for page in (LAST_PAGE, LAST_PAGE + 1, 10**18, 10**20):
        response = await client.get(
            url.format(**ids),
            headers = headers,
            params = {"page": page},
        )
        answers[page] = (response.status_code, response.json().get("items"))

    assert answers == {
        LAST_PAGE: (200,
                    []),
        LAST_PAGE + 1: (422,
                        None),
        10**18: (422,
                 None),
        10**20: (422,
                 None),
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("url", LISTS_WITH_A_SIZE)
async def test_size_of_a_page_has_an_end(client: AsyncClient, reader: Reader, url: str):
    """
    One request cannot load a whole table
    """
    headers, ids = reader

    codes = {}
    for size in (0, 1, settings.PAGINATION_MAX_SIZE, settings.PAGINATION_MAX_SIZE + 1):
        response = await client.get(
            url.format(**ids),
            headers = headers,
            params = {"size": size},
        )
        codes[size] = response.status_code

    assert list(codes.values()) == [422, 200, 200, 422]
