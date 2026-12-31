"""
©AngelaMos | 2026
deps.py

FastAPI dependency injection providers for API key
authentication and async database sessions

require_api_key checks the X-API-Key header against
settings.api_key in constant time, returning 401 if
mismatched (no-op when api_key is unconfigured). Every
router except health and websocket depends on it.

It depends on require_own_name itself, because the key of the
quick start can be read in the README, and anybody can point a
name of their own to this machine. For a browser, the page
behind it and the backend are the same site then, but the Host
header says which name that was. localhost, an IP address,
HOST, and the names in ALLOWED_ORIGINS get an answer, and every
other one gets a 421. The probes and the pages that describe
the API answer to all of them, because they do not say who has
sent what

require_dashboard_or_api_key decides who may open a
WebSocket. CORS does not apply there: a browser connects any
page to any address, and names the page in the Origin header.
A page is let in if ALLOWED_ORIGINS lists it, or if it has
the address it connects to and that is localhost or an IP
address. A client without an Origin is no browser and needs
the API key, like everywhere else

get_session yields an AsyncSession of the Database that
lifespan has stored on app.state. A route asks for it with the
scope "function", so the connection goes back before the
answer is sent

Connects to:
  config.py           - settings.api_key, host, and
                         allowed_origins
  factory.py          - app.state.database
  core/database       - Database.session
  core/log_config     - Throttle for refused pages
  infra/nginx         - passes the Host of the page on, and
                         knows the same names
  frontend/vite.config.ts
                      - passes the Host of the page on
  api/                - injected via Depends() in route
                         handlers
"""

import hmac
import logging
import re
from collections.abc import AsyncIterator
from ipaddress import ip_address

from fastapi import (
    Depends,
    Header,
    HTTPException,
    Request,
    status,
    WebSocket,
    WebSocketException,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.core.log_config import Throttle


logger = logging.getLogger(__name__)

_PORT = re.compile(r":\d+$")

_throttle = Throttle()


def _is_api_key(given: str | None) -> bool:
    """
    Whether this is the configured key, or none is configured
    """
    if not settings.api_key:
        return True
    return hmac.compare_digest((given or "").encode(), settings.api_key.encode())


def _configured_origins() -> list[str]:
    """
    The addresses in ALLOWED_ORIGINS, written like a browser does it
    """
    configured = settings.allowed_origins.lower().replace(",", " ").split()
    return [address.removesuffix("/") for address in configured]


def _name_in(address: str) -> str:
    """
    The name in an origin or in a Host header, without the port
    """
    return _PORT.sub("", address.lower().rpartition("://")[2]).strip("[]")


def _is_fixed(name: str) -> bool:
    """
    Whether nobody can point this name to another machine
    """
    try:
        ip_address(name)
    except ValueError:
        return name == "localhost"
    return True


def _is_dashboard(origin: str, host: str) -> bool:
    """
    Whether a page has an address that is configured, or the fixed one that it
    connects to
    """
    known = _configured_origins()
    if _is_fixed(_name_in(host)):
        known += [f"http://{host}", f"https://{host}"]
    if origin in known:
        return True
    if _throttle.allows("origin"):
        logger.warning(
            "No live alerts for the page at %r. If that is the dashboard, add"
            " its address to ALLOWED_ORIGINS",
            origin,
        )
    return False


def require_own_name(request: Request) -> None:
    """
    Refuse a request to a name that can belong to somebody else
    """
    name = _name_in(request.headers.get("host", ""))
    own_names = map(_name_in, [settings.host, *_configured_origins()])
    if not _is_fixed(name) and name not in own_names:
        raise HTTPException(
            status_code = status.HTTP_421_MISDIRECTED_REQUEST,
            detail = "The backend does not know this name. If it is one of its"
            " own, add its address to ALLOWED_ORIGINS",
        )


def require_api_key(
    _own_name: None = Depends(require_own_name),
    x_api_key: str | None = Header(default = None,
                                   alias = "X-API-Key"),
) -> None:
    """
    Enforce API key authentication when api_key is configured in settings
    """
    if not _is_api_key(x_api_key):
        raise HTTPException(status_code = 401, detail = "Invalid API key")


def require_dashboard_or_api_key(websocket: WebSocket) -> None:
    """
    Refuse pages of other sites, and programs that do not have the API key
    """
    origin = websocket.headers.get("origin")
    if origin is None:
        is_welcome = _is_api_key(websocket.headers.get("x-api-key"))
    else:
        is_welcome = _is_dashboard(origin, websocket.headers.get("host", ""))
    if not is_welcome:
        raise WebSocketException(code = status.WS_1008_POLICY_VIOLATION)


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    """
    Yield a database session that has to end in time
    """
    async with request.app.state.database.session() as session:
        yield session
