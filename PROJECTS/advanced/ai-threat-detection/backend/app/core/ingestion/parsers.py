"""
©AngelaMos | 2026
parsers.py

Nginx combined-format log line parser based on string
splitting

ParsedLogEntry is a frozen slotted dataclass holding ip,
timestamp, method, path, query_string, status_code,
response_size, referer, user_agent, and raw_line.
parse_combined splits a line on its quotes, which is safe
because nginx escapes quotes inside every logged value. The
timestamp is the last bracketed part before the request, so
brackets in a Basic auth username cannot displace it.
_split_request takes the request line apart without assuming
single spaces, since nginx accepts and logs any number of
them. Dash placeholders for size and referer become 0 and an
empty string

Connects to:
  core/ingestion/
    pipeline     - parse_combined in parse_worker stage
  core/detection/
    rules        - ParsedLogEntry consumed by RuleEngine
  core/features/
    extractor    - ParsedLogEntry consumed by feature
                    extraction
"""

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen = True, slots = True)
class ParsedLogEntry:
    """
    Structured representation of a single nginx access log line.
    """

    ip: str
    timestamp: datetime
    method: str
    path: str
    query_string: str
    status_code: int
    response_size: int
    referer: str
    user_agent: str
    raw_line: str


_TIMESTAMP_FMT = "%d/%b/%Y:%H:%M:%S %z"
_PROTOCOL_PREFIX = "HTTP/"


def parse_combined(line: str) -> ParsedLogEntry | None:
    """
    Parse an nginx combined-format log line, or return None if it is not one
    """
    try:
        prefix, request_line, status_size, referer, _, user_agent, *_ = line.split('"')

        bracket_open = prefix.rindex("[")
        bracket_close = prefix.rindex("]")
        timestamp = datetime.strptime(
            prefix[bracket_open + 1 : bracket_close],
            _TIMESTAMP_FMT
        )
        method, path, query_string = _split_request(request_line)
        status_code, response_size, *_ = status_size.split()

        return ParsedLogEntry(
            ip = prefix.split()[0],
            timestamp = timestamp,
            method = method,
            path = path,
            query_string = query_string,
            status_code = int(status_code),
            response_size = 0 if response_size == "-" else int(response_size),
            referer = "" if referer == "-" else referer,
            user_agent = user_agent,
            raw_line = line,
        )
    except (ValueError, IndexError):
        return None


def _split_request(request_line: str) -> tuple[str, str, str]:
    """
    Split a request line into method, path, and query string
    """
    method, _, target = request_line.partition(" ")
    uri, _, protocol = target.rpartition(" ")
    if not protocol.startswith(_PROTOCOL_PREFIX):
        uri = target
    path, _, query_string = uri.strip().partition("?")
    return method, path, query_string
