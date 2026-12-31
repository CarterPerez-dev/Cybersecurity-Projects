"""
©AngelaMos | 2026
protocols.py

Reads HTTP and DNS messages, and recognizes other protocols

split_http() finds the HTTP/1 messages in what one side of a connection
sent. A capture can miss packets, so it searches for the next start line
and does not rely on Content-Length alone. Bodies are decompressed, and a
message says in its gap why part of one is missing. DNS questions are read
here, because dpkt raises an error for a name that is not UTF-8.

Key exports:
  split_http() - the HTTP messages in a stream and the bytes around them
  parse_dns() - the questions of a DNS message
  identify_protocol(), contains_tls() - tell a protocol by its bytes
  HttpMessage, DnsRecord, DnsQuery - what the parsers return

Connects to:
  network_scanner.py - calls all of these functions
  exfiltration.py - imports DnsQuery
  limits.py, errors.py - ExpansionLimit stops a body that expands too far
"""

import io
import re
import struct
import zlib
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

from dlp_scanner.errors import ExtractionError
from dlp_scanner.limits import ExpansionLimit


HTTP_METHODS: frozenset[bytes] = frozenset(
    {
        b"GET",
        b"POST",
        b"PUT",
        b"DELETE",
        b"HEAD",
        b"OPTIONS",
        b"PATCH",
        b"CONNECT",
        b"TRACE",
    }
)

HTTP_RESPONSE_PREFIX: bytes = b"HTTP/"
HTTP_START = re.compile(
    rb"(?P<method>%s) (?P<uri>\S++) HTTP/\d\.\d\r?\n"
    rb"|HTTP/\d\.\d \d{3}[^\n]{0,200}\n" % b"|".join(sorted(HTTP_METHODS))
)
HTTP_HEADER = re.compile(
    rb'(?P<name>[^\s:"{}<>]+)[ \t]*:'
    rb"(?P<value>[^\r\n]*(?:\r?\n[ \t][^\r\n]*)*)(?:\r?\n|\Z)"
)
END_OF_HEADERS = re.compile(rb"\r?\n|\Z")
BODY_HEADERS: frozenset[str] = frozenset(
    {
        "content-encoding",
        "content-length",
        "content-type",
        "transfer-encoding",
    }
)
CONTENT_LENGTH = re.compile(r"[0-9]{1,20}")
CHUNKED: str = "chunked"
CHUNK_HEAD = re.compile(
    rb"(?:(?<=\n)|\r?\n)(?P<size>[0-9A-Fa-f]+)[ \t]*(?:;[^\n]*)?\r?\n"
)
READABLE_ENCODINGS: frozenset[str] = frozenset({"", "aws-chunked", "identity"})
ZLIB_ENCODINGS: frozenset[str] = frozenset({"deflate", "gzip", "x-gzip"})
ZLIB_OR_GZIP: int = zlib.MAX_WBITS | 32
INFLATE_STEP_BYTES: int = 1024
DAMAGED_BODY: str = "HTTP body could not be decompressed"
TLS_RECORD_HEADER = re.compile(rb"[\x14-\x17]\x03[\x00-\x04]")
TLS_LENGTH_BYTES: int = 2
SSH_PREFIX: bytes = b"SSH-"
SMTP_BANNER_PREFIX: bytes = b"220 "
DNS_PORT: int = 53
DNS_HEADER = struct.Struct(">6H")
DNS_TYPE_AND_CLASS = struct.Struct(">2H")
DNS_RESPONSE_FLAG: int = 0x8000
DNS_LABEL_MAX_BYTES: int = 63

DNS_QTYPES: dict[int,
                 str] = {
                     1: "A",
                     2: "NS",
                     5: "CNAME",
                     6: "SOA",
                     12: "PTR",
                     15: "MX",
                     16: "TXT",
                     28: "AAAA",
                     33: "SRV",
                     255: "ANY",
                 }


@dataclass(frozen = True, slots = True)
class HttpMessage:
    """
    Parsed HTTP request or response, and why part of its body is missing
    """

    method: str
    uri: str
    headers: dict[str, str]
    body: str
    is_request: bool
    gap: str = ""


@dataclass(frozen = True, slots = True)
class DnsQuery:
    """
    A single DNS query entry
    """

    name: str
    query_type: str
    query_class: str


@dataclass(frozen = True, slots = True)
class DnsRecord:
    """
    Header and questions of a DNS message
    """

    queries: list[DnsQuery] = field(default_factory = list)
    is_response: bool = False
    transaction_id: int = 0


def split_http(stream: bytes) -> Iterator[HttpMessage | bytes]:
    """
    Split what one side of a connection sent into its HTTP messages

    The bytes around them are returned as they are. A capture can begin in the
    middle of a message or miss a packet, so the next message is searched for
    instead of expected
    """
    position = unread = 0
    while start := HTTP_START.search(stream, position):
        message, position = _read_message(stream, start)
        if message is not None:
            if unread < start.start():
                yield stream[unread : start.start()]
            yield message
            unread = position
    if unread < len(stream):
        yield stream[unread :]


def parse_dns(
    payload: bytes,
) -> DnsRecord | None:
    """
    Parse the questions of a DNS message from a raw UDP payload

    The records behind them are left alone, because nothing in an answer may
    keep the scanner from reading a question
    """
    try:
        transaction_id, flags, count, *_ = DNS_HEADER.unpack_from(payload)
        queries: list[DnsQuery] = []
        position = DNS_HEADER.size
        for _ in range(count):
            name, position = _read_dns_name(payload, position)
            qtype, qclass = DNS_TYPE_AND_CLASS.unpack_from(payload, position)
            position += DNS_TYPE_AND_CLASS.size
            queries.append(
                DnsQuery(
                    name = name,
                    query_type = DNS_QTYPES.get(qtype,
                                                str(qtype)),
                    query_class = str(qclass),
                )
            )
    except (struct.error, IndexError, ValueError):
        return None

    return DnsRecord(
        queries = queries,
        is_response = bool(flags & DNS_RESPONSE_FLAG),
        transaction_id = transaction_id,
    )


def identify_protocol(
    payload: bytes,
) -> str:
    """
    Identify application-layer protocol via DPI
    """
    if not payload:
        return "unknown"

    if _is_http_request(payload):
        return "http"

    if payload.startswith(HTTP_RESPONSE_PREFIX):
        return "http"

    if TLS_RECORD_HEADER.match(payload):
        return "tls"

    if payload.startswith(SSH_PREFIX):
        return "ssh"

    if payload.startswith(SMTP_BANNER_PREFIX):
        return "smtp"

    return "unknown"


def contains_tls(stream: bytes) -> bool:
    """
    Look for a TLS record that is followed by another one

    That finds TLS behind a plaintext greeting, and in a capture that starts
    in the middle of a record
    """
    for header in TLS_RECORD_HEADER.finditer(stream):
        body_start = header.end() + TLS_LENGTH_BYTES
        length = int.from_bytes(stream[header.end(): body_start])
        if TLS_RECORD_HEADER.match(stream, body_start + length):
            return True
    return False


def _is_http_request(payload: bytes) -> bool:
    """
    Check if payload starts with an HTTP method
    """
    first_space = payload.find(b" ")
    if first_space < 3 or first_space > 7:
        return False
    return payload[: first_space] in HTTP_METHODS


def _read_message(
    stream: bytes,
    start: re.Match[bytes],
) -> tuple[HttpMessage | None,
           int]:
    """
    Read one message as far as it was captured, and tell where it ends

    If anything but headers follows the first line, it is no message. The
    position is where reading them stopped
    """
    headers, position = _read_headers(stream, start.end())
    end_of_headers = END_OF_HEADERS.match(stream, position)
    if end_of_headers is None:
        return None, position

    is_request = start["method"] is not None
    position = end_of_headers.end()
    raw_body, position = _read_body(stream, position, headers, is_request)
    body, gap = _decode_body(raw_body, headers)
    message = HttpMessage(
        method = (start["method"] or b"").decode(),
        uri = (start["uri"] or b"").decode("utf-8",
                                           errors = "replace"),
        headers = headers,
        body = body.decode("utf-8",
                           errors = "replace"),
        is_request = is_request,
        gap = gap,
    )
    return message, position


def _read_headers(stream: bytes, position: int) -> tuple[dict[str, str], int]:
    """
    Read header lines until something else comes, and join repeated ones

    A value goes on in the next line if that starts with a space
    """
    values: dict[str, list[str]] = {}
    while header := HTTP_HEADER.match(stream, position):
        name = header["name"].decode("utf-8", errors = "replace").lower()
        lines = header["value"].decode("utf-8", errors = "replace").split("\n")
        value = "\n".join(line.strip() for line in lines)
        values.setdefault(name, []).append(value)
        position = header.end()
    return {name: ", ".join(parts) for name, parts in values.items()}, position


def _read_body(
    stream: bytes,
    position: int,
    headers: Mapping[str,
                     str],
    is_request: bool,
) -> tuple[bytes,
           int]:
    """
    Read a body as far as it was captured, and tell where it ends

    An answer to a HEAD request names the size of a body that is not sent, so
    the next answer follows its headers. The size is also wrong if a packet is
    missing. Unless another message follows the body, it ends at the next one
    there is. So does a body whose size is unknown
    """
    if not is_request and stream.startswith(HTTP_RESPONSE_PREFIX, position):
        return b"", position

    transfer_encoding = headers.get("transfer-encoding", "").strip().lower()
    if transfer_encoding.endswith(CHUNKED):
        return _read_chunks(stream, position)

    length = headers.get("content-length", "").strip()
    if transfer_encoding in READABLE_ENCODINGS and CONTENT_LENGTH.fullmatch(length):
        end = position + int(length)
        is_complete = end == len(stream) or (
            end < len(stream) and HTTP_START.match(stream,
                                                   end)
        )
        if not is_complete:
            end = min(end, _find_message(stream, position))
    elif headers.keys() & BODY_HEADERS:
        end = _find_message(stream, position)
    else:
        end = position
    return stream[position : end], end


def _read_chunks(stream: bytes, position: int) -> tuple[bytes, int]:
    """
    Join the chunks of a body, and tell where it ends

    A chunk without another one behind it is damaged, or the last that was
    captured. What follows is kept as it is, up to the next message
    """
    chunks: list[bytes] = []
    start = end = position
    while head := CHUNK_HEAD.match(stream, end):
        chunks.append(stream[start : end])
        start = head.end()
        end = min(start + int(head["size"], 16), len(stream))
        if start == end:
            return b"".join(chunks), end

    end = _find_message(stream, start)
    return b"".join([*chunks, stream[start : end]]), end


def _find_message(stream: bytes, position: int) -> int:
    """
    Find where the next message starts, or else the end of the stream
    """
    start = HTTP_START.search(stream, position)
    return start.start() if start else len(stream)


def _decode_body(body: bytes, headers: Mapping[str, str]) -> tuple[bytes, str]:
    """
    Undo the encodings of a body, and tell why part of it is missing

    Its chunks are joined already. A body that does not expand at all is
    returned as it is. Some proxies expand it themselves and leave the header
    """
    limit = ExpansionLimit(len(body))
    gap = ""
    for name, encoding in _list_encodings(headers):
        if body and encoding not in ZLIB_ENCODINGS:
            return body, f"{name} of the HTTP body is not supported"
        content, damage = _inflate(body, limit)
        if content or not damage:
            body = content
        gap = gap or damage
    return body, gap


def _list_encodings(headers: Mapping[str, str]) -> Iterator[tuple[str, str]]:
    """
    List what has to be undone to read a body, in that order

    A header names its encodings in the order in which they were applied. The
    Transfer-Encoding is applied after the Content-Encoding
    """
    content = headers.get("content-encoding", "").lower()
    transfer = headers.get("transfer-encoding", "").lower().removesuffix(CHUNKED)
    for name, encodings in (
        ("Transfer-Encoding", transfer),
        ("Content-Encoding", content),
    ):
        for encoding in reversed(encodings.split(",")):
            if encoding.strip() not in READABLE_ENCODINGS:
                yield name, encoding.strip()


def _inflate(body: bytes, limit: ExpansionLimit) -> tuple[bytes, str]:
    """
    Decompress a body as far as possible, and tell what stopped it

    A body that just ends too early is not a gap, because all of it was read.
    Small steps keep most of what precedes the damage
    """
    decompressor = zlib.decompressobj(ZLIB_OR_GZIP)
    compressed = io.BytesIO(body)
    content = bytearray()
    gap = ""
    try:
        while not decompressor.eof and (step := compressed.read(INFLATE_STEP_BYTES)):
            piece = decompressor.decompress(step)
            limit.count(len(piece))
            content += piece
        if decompressor.unused_data or compressed.read(1):
            gap = DAMAGED_BODY
    except zlib.error:
        gap = DAMAGED_BODY
    except ExtractionError as exc:
        gap = f"HTTP body {exc}"
    return bytes(content), gap


def _read_dns_name(payload: bytes, position: int) -> tuple[str, int]:
    """
    Read the labels of a name, and tell where it ends

    A name can hold any bytes, and data that leaves through DNS often does.
    Each byte that is not text becomes one character, so a label keeps its
    length and its randomness
    """
    labels: list[bytes] = []
    while length := payload[position]:
        if length > DNS_LABEL_MAX_BYTES:
            raise ValueError("not a label")
        labels.append(payload[position + 1 : position + 1 + length])
        position += 1 + length
    name = b".".join(labels).decode("utf-8", errors = "surrogateescape")
    return name, position + 1
