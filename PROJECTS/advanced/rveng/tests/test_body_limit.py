"""
©AngelaMos | 2026
test_body_limit.py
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
    return b'{"answer": "1337"'.ljust(size - 1) + b"}"


async def _in_chunks(body: bytes) -> AsyncIterator[bytes]:
    for start in range(0, len(body), CHUNK):
        yield body[start : start + CHUNK]


async def _never_read() -> AsyncIterator[bytes]:
    yield pytest.fail("the body was read")


async def _post(content: AsyncIterator[bytes], **headers: str) -> httpx.Response:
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
