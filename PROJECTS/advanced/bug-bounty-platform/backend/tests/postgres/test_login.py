"""
©AngelaMos | 2026
test_login.py
"""

import pytest
from httpx import AsyncClient


URL_LOGIN = "/v1/auth/login"


@pytest.mark.asyncio
async def test_login_name_with_a_nul_character_is_a_wrong_login(client: AsyncClient):
    """
    PostgreSQL refuses the character even in a search, and the form has no schema

    SQLite searches for it like for any other, so only this server shows the difference
    """
    response = await client.post(
        URL_LOGIN,
        data = {
            "username": "b\x00b@example.com",
            "password": "ValidPass123",
        },
    )

    assert response.status_code == 401
