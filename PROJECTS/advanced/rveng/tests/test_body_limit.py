"""
©AngelaMos | 2026
test_body_limit.py

Tests for the limit on the size of a request body

One request sends its body in chunks and does not say how long it will be. The
other one declares a length over the limit, and its body fails the test as soon
as it is read. That refusal also needs the CORS header, because without it a
page of the dev server could not read the answer.

Tests:
  In chunks - a body at the limit is graded, and one byte more gives 413
  Declared - 413 before anything of the body is read

Connects to:
  app.py - create_app(), which brings the limited router along
  limits.py - MAX_BODY_BYTES
  store.py - InMemoryProgress
"""

import asyncio
from collections.abc import AsyncIterator

import httpx
import pytest
from rveng.api.app import create_app
from rveng.api.limits import MAX_BODY_BYTES
from rveng.api.store import InMemoryProgress


SUBMIT = "http://rveng/api/challenges/05-find-the-gate/submit"
DEV_PAGE = "http://localhost:5173"
HEADERS = {"content-type": "application/json", "origin": DEV_PAGE}
CHUNK = 4096


def _right_answer_in(size: int) -> bytes:
    """
    Pad a right answer with blanks to an exact number of bytes
    """
    return b'{"answer": "1337"'.ljust(size - 1) + b"}"


async def _in_chunks(body: bytes) -> AsyncIterator[bytes]:
    """
    Hand out a body piece by piece, so that httpx cannot declare its length
    """
    for start in range(0, len(body), CHUNK):
        yield body[start : start + CHUNK]


async def _never_read() -> AsyncIterator[bytes]:
    """
    A body that fails the test as soon as somebody asks for it
    """
    yield pytest.fail("the body was read")


async def _post(content: AsyncIterator[bytes], **headers: str) -> httpx.Response:
    """
    Submit a body to a new app, as a page of the dev server would
    """
    transport = httpx.ASGITransport(create_app(progress = InMemoryProgress()))
    async with httpx.AsyncClient(transport = transport, headers = HEADERS) as client:
        return await client.post(SUBMIT, content = content, headers = headers)


@pytest.mark.parametrize(
    "size, status",
    [(MAX_BODY_BYTES,
      200),
     (MAX_BODY_BYTES + 1,
      413)]
)
def test_body_sent_in_chunks_is_held_to_the_limit(size: int, status: int):
    response = asyncio.run(_post(_in_chunks(_right_answer_in(size))))
    assert "content-length" not in response.request.headers
    assert response.status_code == status


def test_body_that_declares_too_much_is_refused_before_it_is_read():
    length = {"content-length": str(MAX_BODY_BYTES + 1)}
    response = asyncio.run(_post(_never_read(), **length))
    assert response.status_code == 413
    assert response.headers["access-control-allow-origin"] == DEV_PAGE
