"""
©AngelaMos | 2026
test_api_docs.py

Tests for the addresses in the API documentation

The docs are at /api/docs behind nginx and at /docs on the port of the
backend itself. Logging in there has to work from both, so TOKEN_URL in
core/dependencies.py is relative.

Tests:
  The Authorize dialog finds the login route from both addresses
  The root route links to the docs

Connects to:
  factory.py - the root route, and the API document at /openapi.json
  conftest.py - client, with the root path that uvicorn gets
"""

from urllib.parse import urljoin, urlsplit

import pytest
from httpx import AsyncClient


URL_LOGIN = "/v1/auth/login"

PROXIED_DOCS = "http://localhost:8420/api/docs"
DIRECT_DOCS = "http://localhost:5420/docs"


@pytest.mark.asyncio
async def test_authorize_dialog_reaches_the_login_route(client: AsyncClient):
    """
    The token URL works from the docs behind nginx and from the backend itself

    nginx forwards nothing outside of /api/, so an absolute path would only work directly
    """
    response = await client.get("/openapi.json")
    schemes = response.json()["components"]["securitySchemes"]
    token_urls = {
        flow["tokenUrl"]
        for scheme in schemes.values()
        for flow in scheme["flows"].values()
    }

    assert token_urls
    for token_url in token_urls:
        proxied = urlsplit(urljoin(PROXIED_DOCS, token_url)).path
        direct = urlsplit(urljoin(DIRECT_DOCS, token_url)).path
        assert proxied == f"/api{URL_LOGIN}"
        assert direct == URL_LOGIN


@pytest.mark.asyncio
async def test_root_links_to_the_docs(client: AsyncClient):
    """
    The link works for clients behind nginx, and the backend itself accepts it too
    """
    docs_url = (await client.get("/")).json()["docs_url"]

    assert docs_url == urlsplit(PROXIED_DOCS).path
    assert (await client.get(docs_url)).status_code == 200
