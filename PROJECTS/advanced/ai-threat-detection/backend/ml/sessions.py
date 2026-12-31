"""
©AngelaMos | 2026
sessions.py

Gives training requests the context that live requests have

The pipeline judges a request together with what its client
did in the last ten minutes, at some hour of some weekday,
coming from some country. Generated and CSIC requests have no
client and no time of their own. A model trained on them as
they are has only ever seen zeros where live traffic has
counts and intervals, and calls every live request anomalous

as_sessions splits a list of bare requests into runs. Each run
becomes one client, with an address, a user agent or several,
a pace, a start within the last TRAINING_WINDOW_DAYS, and a
share of requests that fail. Attacks and normal requests go
through the same function, so nothing it adds gives the label
away: a classifier has to look at the request itself. The
exception is the user agent, which the caller chooses: a scan
gets the name of a scanner. vectorize replays the result in
order, the way the feature stage of the pipeline handles live
traffic, with the same extractor, ClientWindow, and encoder

Connects to:
  core/features/aggregator - ClientWindow, window sizes
  core/features/extractor  - extract_request_features
  core/features/encoder    - encode_for_inference
  ml/synthetic             - generated requests
  ml/data_loader           - CSIC requests
"""

import ipaddress
import random
from collections import defaultdict, deque
from collections.abc import Iterable, Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import NamedTuple

from app.core.features.aggregator import (
    MAX_WINDOW_MEMBERS,
    WINDOW_10M,
    WINDOW_1M,
    WINDOW_5M,
    ClientWindow,
)
from app.core.features.encoder import encode_for_inference
from app.core.features.extractor import extract_request_features
from app.core.ingestion.parsers import ParsedLogEntry


TRAINING_WINDOW_DAYS = 28

SINGLE_REQUEST_SHARE = 0.3
MEAN_SESSION_REQUESTS = 20
MAX_SESSION_REQUESTS = 200
MEAN_GAPS_SECONDS = (0.05, 0.3, 1.0, 5.0, 30.0)
ERROR_SHARES = (0.0, 0.0, 0.02, 0.1, 0.3)

MIN_LOG_SIZE = 0.0
MAX_LOG_SIZE = 14.0
LOG_SIZE_SPREAD = 1.5
MAX_SHORT_ANSWER = 2000

SUCCESS_CODES: dict[int, int] = {200: 85, 304: 8, 302: 4, 301: 3}
ERROR_CODES: dict[int, int] = {404: 70, 401: 8, 403: 8, 500: 7, 400: 4, 503: 3}

PRIVATE_ADDRESS_SHARE = 0.15
SHARED_ADDRESS_SHARE = 0.25
UNKNOWN_COUNTRY_SHARE = 0.4
COUNTRIES = (
    "AU",
    "BR",
    "CA",
    "DE",
    "ES",
    "FR",
    "GB",
    "IN",
    "JP",
    "MX",
    "NL",
    "PL",
    "SE",
    "UA",
    "US",
    "ZA",
)


class _Client(NamedTuple):
    """
    Where a run of requests comes from, and how the site answers it
    """

    ip: str
    user_agents: Sequence[str]
    mean_gap: float
    error_share: float
    log_size: float


class _Seen(NamedTuple):
    """
    What the windowed features need to know about an earlier request
    """

    timestamp: float
    path: str
    path_depth: int
    method: str
    status_code: int
    user_agent: str
    response_size: int


def bare_request(
    method: str,
    path: str,
    query_string: str = "",
    user_agent: str = "",
) -> ParsedLogEntry:
    """
    A request without a client, a time, or an answer, for as_sessions to
    complete. A user agent is only given if the source of the request has one
    """
    return ParsedLogEntry(
        ip = "192.0.2.1",
        timestamp = datetime(2026,
                             1,
                             1,
                             tzinfo = UTC),
        method = method,
        path = path,
        query_string = query_string,
        status_code = 200,
        response_size = 0,
        referer = "",
        user_agent = user_agent,
        raw_line = "",
    )


def as_sessions(
    requests: Sequence[ParsedLogEntry],
    user_agents: Sequence[str] = (),
) -> list[ParsedLogEntry]:
    """
    Turn bare requests into the traffic of clients. Those without a user
    agent get the one of their client, which is picked from user_agents
    """
    now = datetime.now(UTC).replace(microsecond = 0)
    completed: list[ParsedLogEntry] = []
    while len(completed) < len(requests):
        start = len(completed)
        client = _random_client(user_agents)
        age = float(random.randint(0, TRAINING_WINDOW_DAYS * 86400))

        for request in requests[start : start + _random_session_length()]:
            status_code, response_size = _random_answer(client)
            completed.append(
                replace(
                    request,
                    ip = client.ip,
                    timestamp = now - timedelta(seconds = int(age)),
                    status_code = status_code,
                    response_size = response_size,
                    user_agent = (
                        request.user_agent or random.choice(client.user_agents)
                    ),
                )
            )
            age -= random.expovariate(1 / client.mean_gap)
    return completed


def vectorize(entries: Iterable[ParsedLogEntry]) -> list[list[float]]:
    """
    The 35-dim vectors the pipeline would compute for requests in log order
    """
    history: dict[str, deque[_Seen]] = defaultdict(deque)
    vectors: list[list[float]] = []
    for entry in entries:
        features = extract_request_features(entry, country_of(entry.ip))
        recent = history[entry.ip]
        recent.append(
            _Seen(
                timestamp = entry.timestamp.timestamp(),
                path = entry.path,
                path_depth = int(features["path_depth"]),
                method = entry.method,
                status_code = entry.status_code,
                user_agent = entry.user_agent,
                response_size = entry.response_size,
            )
        )
        while recent[0].timestamp < recent[-1].timestamp - WINDOW_10M:
            recent.popleft()
        features.update(_client_window(recent).features())
        vectors.append(encode_for_inference(features))
    return vectors


def country_of(ip: str) -> str:
    """
    Stand-in for the GeoIP lookup. Some public addresses stay unknown, as
    they all do without a GeoIP database
    """
    address = ipaddress.ip_address(ip)
    choice = random.Random(int(address))
    if address.is_private or choice.random() < UNKNOWN_COUNTRY_SHARE:
        return ""
    return choice.choice(COUNTRIES)


def _client_window(recent: deque[_Seen]) -> ClientWindow:
    """
    Read a client's history the way WindowAggregator reads it from Redis
    """
    now = recent[-1].timestamp
    last_5m = [seen for seen in recent if seen.timestamp >= now - WINDOW_5M]
    latest_5m = last_5m[-MAX_WINDOW_MEMBERS :]
    return ClientWindow(
        req_count_1m = sum(seen.timestamp >= now - WINDOW_1M for seen in last_5m),
        req_count_5m = len(last_5m),
        req_count_10m = len(recent),
        unique_paths_5m = len({seen.path
                               for seen in last_5m}),
        unique_uas_10m = len({seen.user_agent
                              for seen in recent}),
        statuses_5m = [seen.status_code for seen in latest_5m],
        sizes_5m = [seen.response_size for seen in latest_5m],
        methods_5m = [seen.method for seen in latest_5m],
        depths_5m = [seen.path_depth for seen in latest_5m],
        timestamps_10m = [seen.timestamp for seen in recent][-MAX_WINDOW_MEMBERS :],
    )


def _random_client(user_agents: Sequence[str]) -> _Client:
    """
    A visitor, a program, or an address that many clients share
    """
    host = f"{random.randint(0, 255)}.{random.randint(1, 254)}"
    if random.random() < PRIVATE_ADDRESS_SHARE:
        ip = f"172.{random.randint(16, 31)}.{host}"
    else:
        ip = f"{random.randint(20, 99)}.{random.randint(0, 255)}.{host}"

    if user_agents and random.random() >= SHARED_ADDRESS_SHARE:
        user_agents = [random.choice(user_agents)]
    return _Client(
        ip = ip,
        user_agents = user_agents,
        mean_gap = random.choice(MEAN_GAPS_SECONDS),
        error_share = random.choice(ERROR_SHARES),
        log_size = random.uniform(MIN_LOG_SIZE,
                                  MAX_LOG_SIZE),
    )


def _random_session_length() -> int:
    """
    Number of requests a client sends, often just one
    """
    if random.random() < SINGLE_REQUEST_SHARE:
        return 1
    length = 1 + int(random.expovariate(1 / MEAN_SESSION_REQUESTS))
    return min(length, MAX_SESSION_REQUESTS)


def _random_answer(client: _Client) -> tuple[int, int]:
    """
    Status code and body size of an answer. Successful ones are around the
    size the client usually gets, redirects and errors are short
    """
    failed = random.random() < client.error_share
    codes = ERROR_CODES if failed else SUCCESS_CODES
    status_code = random.choices(list(codes), list(codes.values()))[0]
    if status_code == 304:
        return status_code, 0
    if status_code >= 300:
        return status_code, random.randint(0, MAX_SHORT_ANSWER)
    return status_code, int(random.lognormvariate(client.log_size, LOG_SIZE_SPREAD))
