"""
©AngelaMos | 2026
test_protocols.py

Tests for reading HTTP and DNS, and for telling protocols apart

Most of them build a stream of HTTP messages, and every body has to come out
as it was sent. Some streams have what real captures have: a lost packet, a
wrong size, or headers whose body was never sent. What expands to 30 MB has
to stop at its limit. Two tests measure how the time grows with the input.

Tests:
  split_http() - bodies, headers, compression, and lost packets
  parse_dns() - questions, odd bytes in names, and broken messages
  identify_protocol(), contains_tls() - HTTP, TLS, SSH, SMTP, and STARTTLS

Connects to:
  protocols.py - all of these functions
  captures.py, timing.py - messages to read, and growth()
"""

import gzip
import struct
import zlib
from collections.abc import Callable

import pytest
from hypothesis import given
from hypothesis import strategies as st

from dlp_scanner.network.protocols import (
    HttpMessage,
    _is_http_request,
    contains_tls,
    identify_protocol,
    parse_dns,
    split_http,
)
from tests.captures import (
    dns_query,
    dns_response,
    http_chunks,
    http_request,
    http_response,
)
from tests.timing import LINEAR_LIMIT, growth


def _first_message(payload: bytes) -> HttpMessage | None:
    """
    Read the message that a payload starts with
    """
    part = next(split_http(payload))
    return part if isinstance(part, HttpMessage) else None


def _bodies(stream: bytes) -> list[str | bytes]:
    """
    List the bodies of the messages in a stream and the bytes around them
    """
    return [
        part.body if isinstance(part,
                                HttpMessage) else part for part in split_http(stream)
    ]


class TestIdentifyProtocol:
    def test_http_get_request(self) -> None:
        payload = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
        assert identify_protocol(payload) == "http"

    def test_http_post_request(self) -> None:
        payload = b"POST /api HTTP/1.1\r\n\r\n"
        assert identify_protocol(payload) == "http"

    def test_http_response(self) -> None:
        payload = b"HTTP/1.1 200 OK\r\n\r\n"
        assert identify_protocol(payload) == "http"

    def test_tls_handshake(self) -> None:
        payload = b"\x16\x03\x01\x00\x05hello"
        assert identify_protocol(payload) == "tls"

    @pytest.mark.parametrize("record_type", [0x14, 0x15, 0x16, 0x17])
    def test_every_tls_record_type(self, record_type: int) -> None:
        payload = bytes([record_type]) + b"\x03\x03\x00\x05hello"
        assert identify_protocol(payload) == "tls"

    @pytest.mark.parametrize("payload", [b"\x13\x03\x03", b"\x18\x03\x03", b"\x16\x04"])
    def test_other_leading_bytes_are_not_tls(self, payload: bytes) -> None:
        assert identify_protocol(payload + b"\x00\x05hello") == "unknown"

    def test_ssh_banner(self) -> None:
        payload = b"SSH-2.0-OpenSSH_8.9\r\n"
        assert identify_protocol(payload) == "ssh"

    def test_smtp_banner(self) -> None:
        payload = b"220 mail.example.com ESMTP"
        assert identify_protocol(payload) == "smtp"

    def test_unknown_protocol(self) -> None:
        payload = b"\x00\x01\x02\x03"
        assert identify_protocol(payload) == "unknown"

    def test_empty_payload(self) -> None:
        assert identify_protocol(b"") == "unknown"


class TestContainsTls:
    RECORD = b"\x17\x03\x03\x00\x05hello"

    @pytest.mark.parametrize("before", [b"", b"STARTTLS\r\n", b"\x9c\x01\xfe"])
    def test_two_records_in_a_row(self, before: bytes) -> None:
        assert contains_tls(before + self.RECORD * 2)

    @pytest.mark.parametrize(
        "stream",
        [b"",
         b"plain text",
         RECORD,
         RECORD + b"x" + RECORD],
    )
    def test_anything_else(self, stream: bytes) -> None:
        assert not contains_tls(stream)


class TestIsHttpRequest:
    def test_get_is_http(self) -> None:
        assert _is_http_request(b"GET /path HTTP/1.1")

    def test_delete_is_http(self) -> None:
        assert _is_http_request(b"DELETE /resource HTTP/1.1")

    def test_random_bytes_not_http(self) -> None:
        assert not _is_http_request(b"\x00\x01\x02")

    def test_short_payload_not_http(self) -> None:
        assert not _is_http_request(b"HI")


class TestParseHttp:
    def test_parse_get_request(self) -> None:
        raw = (b"GET /index.html HTTP/1.1\r\n"
               b"Host: example.com\r\n"
               b"\r\n")
        result = _first_message(raw)
        assert result is not None
        assert result.method == "GET"
        assert result.uri == "/index.html"
        assert result.is_request is True
        assert "host" in result.headers

    def test_parse_post_with_body(self) -> None:
        body = b"key=value"
        raw = (b"POST /api HTTP/1.1\r\n"
               b"Content-Length: 9\r\n"
               b"\r\n" + body)
        result = _first_message(raw)
        assert result is not None
        assert result.method == "POST"
        assert result.body == "key=value"

    def test_parse_response(self) -> None:
        raw = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html\r\n"
            b"Content-Length: 5\r\n"
            b"\r\nhello"
        )
        result = _first_message(raw)
        assert result is not None
        assert result.is_request is False
        assert result.body == "hello"

    def test_invalid_data_returns_none(self) -> None:
        assert _first_message(b"\x00\x01") is None

    def test_repeated_header_becomes_one_string(self) -> None:
        raw = b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"
        result = _first_message(raw)
        assert result is not None
        assert result.headers["set-cookie"] == "a=1, b=2"

    def test_header_that_goes_on_in_the_next_lines(self) -> None:
        raw = b"GET / HTTP/1.1\r\nCookie: a=1;\r\n b=2;\n\tc=3\r\nHost: x\r\n\r\n"
        result = _first_message(raw)
        assert result is not None
        assert result.headers == {"cookie": "a=1;\nb=2;\nc=3", "host": "x"}

    @pytest.mark.parametrize(
        "length",
        ["many",
         "-20",
         "4\r\nContent-Length: 4",
         "9" * 5000],
        ids = ["word",
               "negative",
               "twice",
               "endless"],
    )
    def test_size_that_makes_no_sense_is_not_used(self, length: str) -> None:
        head = f"POST / HTTP/1.1\r\nContent-Length: {length}\r\n\r\n"
        result = _first_message(head.encode() + b"body")
        assert result is not None
        assert (result.body, result.gap) == ("body", "")

    def test_text_that_starts_like_a_request_returns_none(self) -> None:
        assert _first_message(b"DELETE FROM users WHERE id = 1\r\n\r\n") is None


class TestSeveralMessagesOnOneConnection:
    ZIPPED = http_response(gzip.compress(b"zipped"), "Content-Encoding: gzip\r\n")

    def test_every_message_is_read(self) -> None:
        stream = http_request("first") + http_request("") + http_request("third")
        assert _bodies(stream) == ["first", "", "third"]

    def test_request_without_a_length_has_no_body(self) -> None:
        first = b"GET / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
        assert _bodies(first + http_request("second")) == ["", "second"]

    @pytest.mark.parametrize(
        "head",
        [
            b"HTTP/1.1 100 Continue\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Type: text/plain\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5000\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5000\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
        ],
        ids = [
            "continue",
            "no content",
            "not modified",
            "head with length",
            "head with chunks",
            "head without length",
        ],
    )
    def test_response_that_was_sent_without_its_body(self, head: bytes) -> None:
        assert _bodies(head + self.ZIPPED) == ["", "zipped"]
        assert _bodies(head) == [""]

    def test_next_response_is_as_long_as_the_body_that_was_not_sent(self) -> None:
        head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(self.ZIPPED)}\r\n\r\n".encode()
        assert _bodies(head + self.ZIPPED * 2) == ["", "zipped", "zipped"]

    def test_request_whose_body_starts_like_a_response(self) -> None:
        body = "HTTP/1.1 200 OK\r\nX-Note: from a log\r\n\r\nend"
        assert _bodies(http_request(body)) == [body]

    def test_response_that_ends_with_the_connection(self) -> None:
        head = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n"
        assert _bodies(head + b"until\r\nthe end") == ["until\r\nthe end"]
        head = b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\n"
        assert _bodies(head + b"until\r\nthe end") == ["", b"until\r\nthe end"]

    @pytest.mark.parametrize("status", [b"200 OK", b"304 Not Modified"])
    def test_messages_behind_a_response_without_a_length(self, status: bytes) -> None:
        head = b"HTTP/1.1 " + status + b"\r\nContent-Type: text/plain\r\n\r\n"
        stream = head + b"rest of a body" + self.ZIPPED * 2
        assert _bodies(stream) == ["rest of a body", "zipped", "zipped"]

    def test_bytes_that_belong_to_no_message_are_kept(self) -> None:
        chunked = (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"5\r\nchunk\r\n0\r\nX-Trailer: a\r\n\r\n"
        )
        assert _bodies(b"tail" + http_request("a") + b"\r\n" + http_request("b")) == [
            b"tail",
            "a",
            b"\r\n",
            "b",
        ]
        assert _bodies(chunked + self.ZIPPED + b"\x81\x05hello") == [
            "chunk",
            b"X-Trailer: a\r\n\r\n",
            "zipped",
            b"\x81\x05hello",
        ]

    @pytest.mark.parametrize("stream", [b"plain text", b"\x00\x01", b"GET /\r\n"])
    def test_stream_without_a_message_is_returned_whole(self, stream: bytes) -> None:
        assert _bodies(stream) == [stream]

    @pytest.mark.parametrize("header", ["Content-Length: many", "Transfer-Encoding: x"])
    def test_body_of_unknown_size_ends_at_the_next_message(self, header: str) -> None:
        first = f"POST / HTTP/1.1\r\n{header}\r\n\r\nfirst".encode()
        assert _bodies(first + http_request("next")) == ["first", "next"]

    @pytest.mark.parametrize("chunked", [False, True])
    def test_messages_after_a_lost_packet_are_read(self, chunked: bool) -> None:
        if chunked:
            head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            damaged = head + b"3e8\r\n" + b"a" * 1000 + b"\r\n0\r\n\r\n"
        else:
            damaged = http_response("a" * 1000)
        stream = damaged + self.ZIPPED * 2
        middle = len(damaged) - 500
        bodies = _bodies(stream[: middle] + stream[middle + 300 :])
        assert bodies[-2 :] == ["zipped", "zipped"]
        assert str(bodies[0]).startswith("a" * 600)

    @given(
        st.lists(
            st.tuples(
                st.sampled_from(["request",
                                 "response",
                                 "chunks"]),
                st.lists(
                    st.sampled_from(
                        [
                            "text",
                            "\r\n",
                            "0\r\n\r\n",
                            "GET / HTTP/1.1\r\n",
                            "HTTP/1.1 200 OK\r\n\r\n"
                        ]
                    )
                ),
            )
        )
    )
    def test_any_sequence_of_messages_is_read_as_it_was_sent(
        self,
        messages: list[tuple[str,
                             list[str]]],
    ) -> None:
        stream, expected = b"", list[str | bytes]()
        for kind, pieces in messages:
            body = "".join(["body: ", *pieces])
            expected.append(body)
            if kind == "request":
                stream += http_request(body)
            elif kind == "response":
                stream += http_response(body)
            else:
                stream += b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                for piece in ("body: ", *pieces, ""):
                    stream += f"{len(piece):x}\r\n{piece}\r\n".encode()
                expected.append(b"\r\n")
        assert _bodies(stream) == expected

    def test_cost_grows_with_the_number_of_messages_not_its_square(self) -> None:
        def read(count: int) -> None:
            """
            Split a stream of this many requests and count them
            """
            stream = http_request("x" * 2000) * count
            assert sum(1 for _ in split_http(stream)) == count

        assert growth(read, 2000) < LINEAR_LIMIT

    @pytest.mark.parametrize(
        "hostile",
        [
            b"HTTP/1.1 200 ",
            b"GET ",
            b"GET / HTTP/1.1\r\n",
            b"X:GET / HTTP/1.1\r\n",
            b"GET / HTTP/1.1\r\nA:\r\n",
            b"GET / HTTP/1.1\r\nA:\r\n \r",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: x\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx",
            b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nx",
        ],
    )
    @pytest.mark.parametrize("opening", [b"", b"GET / HTTP/1.1\r\nA:"])
    def test_repeated_input_does_not_take_quadratic_time(
        self,
        opening: bytes,
        hostile: bytes,
    ) -> None:
        def read(size: int) -> None:
            """
            Split a stream with this many hostile bytes in it
            """
            stream = opening + (hostile * size)[: size]
            stream += b"\r\nContent-Length: many\r\n\r\n"
            for _ in split_http(stream):
                pass

        assert growth(read, 100_000) < LINEAR_LIMIT


class TestCompressedHttpBody:
    TEXT = "".join(f"{number},{number * 7919 % 10007}\n" for number in range(4000))
    DAMAGED = "HTTP body could not be decompressed"

    @staticmethod
    def _response(body: bytes, encoding: str, chunk: int = 0) -> bytes:
        """
        Build a response whose body is sent whole or in chunks
        """
        framing = "Transfer-Encoding: chunked" if chunk else f"Content-Length: {len(body)}"
        head = f"HTTP/1.1 200 OK\r\nContent-Encoding: {encoding}\r\n{framing}\r\n\r\n"
        return head.encode() + (http_chunks(body, chunk) if chunk else body)

    @pytest.mark.parametrize("chunk", [0, 1000])
    @pytest.mark.parametrize(
        ("encoding",
         "compress"),
        [
            ("gzip",
             gzip.compress),
            ("x-gzip",
             gzip.compress),
            ("GZip",
             gzip.compress),
            ("deflate",
             zlib.compress),
            ("identity",
             bytes),
        ],
    )
    def test_body_is_expanded(
        self,
        encoding: str,
        compress: Callable[[bytes],
                           bytes],
        chunk: int,
    ) -> None:
        body = compress(self.TEXT.encode())
        message = _first_message(self._response(body, encoding, chunk))
        assert message is not None
        assert message.body == self.TEXT
        assert message.gap == ""

    def test_body_of_a_request(self) -> None:
        body = gzip.compress(self.TEXT.encode())
        head = f"POST / HTTP/1.1\r\nContent-Encoding: gzip\r\nContent-Length: {len(body)}"
        message = _first_message(head.encode() + b"\r\n\r\n" + body)
        assert message is not None
        assert message.body == self.TEXT

    @pytest.mark.parametrize("chunk", [0, 1000])
    @pytest.mark.parametrize("missing", [1, 2000, 7000])
    def test_body_that_was_not_captured_completely(
        self,
        chunk: int,
        missing: int,
    ) -> None:
        body = gzip.compress(self.TEXT.encode())
        payload = self._response(body, "gzip", chunk)
        message = _first_message(payload[:-missing])
        assert message is not None
        assert self.TEXT.startswith(message.body)
        assert len(message.body) > len(self.TEXT) * 0.9 * (1 - missing / len(body))
        assert message.gap == ""

    @pytest.mark.parametrize("chunk", [0, 1000])
    def test_body_with_a_lost_packet(self, chunk: int) -> None:
        body = gzip.compress(self.TEXT.encode())
        payload = self._response(body, "gzip", chunk)
        middle = len(payload) // 2
        message = _first_message(payload[: middle] + payload[middle + 300 :])
        assert message is not None
        assert len(message.body) > len(self.TEXT) * 0.4
        assert message.gap == self.DAMAGED

    @pytest.mark.parametrize("extra", [b"\x00", bytes(5000)])
    def test_data_behind_the_end_of_the_compressed_body(self, extra: bytes) -> None:
        body = gzip.compress(self.TEXT.encode()) + extra
        message = _first_message(self._response(body, "gzip"))
        assert message is not None
        assert message.body == self.TEXT
        assert message.gap == self.DAMAGED

    @pytest.mark.parametrize(
        "text",
        [TEXT,
         '{"ssn": "456-78-9012"}',
         "ssn=456-78-9012",
         "<a>1</a>"],
    )
    def test_text_that_is_only_labeled_as_compressed(self, text: str) -> None:
        message = _first_message(self._response(text.encode(), "gzip"))
        assert message is not None
        assert message.body == text
        assert message.gap == self.DAMAGED

    @pytest.mark.parametrize(
        ("encoding",
         "compress"),
        [("gzip",
          gzip.compress),
         ("deflate",
          zlib.compress)],
    )
    def test_compressed_body_without_content(
        self,
        encoding: str,
        compress: Callable[[bytes],
                           bytes],
    ) -> None:
        message = _first_message(self._response(compress(b""), encoding))
        assert message is not None
        assert (message.body, message.gap) == ("", "")

    def test_chunks_with_extensions_before_another_message(self) -> None:
        body = gzip.compress(self.TEXT.encode())
        payload = self._response(
            body,
            "gzip",
            chunk = 1000
        ).replace(
            b"\r\n3e8\r\n",
            b"\r\n03E8;note=x\r\n",
        )
        message = _first_message(payload + b"HTTP/1.1 200 OK\r\n\r\n")
        assert message is not None
        assert message.body == self.TEXT
        assert message.gap == ""

    @pytest.mark.parametrize(
        "framing",
        [
            "Content-Length: 99999999999999999999",
            "Transfer-Encoding: chunked\r\n\r\n99999999999999999999",
        ],
    )
    def test_size_beyond_the_end_of_the_capture(self, framing: str) -> None:
        separator = "\r\n" if "chunked" in framing else "\r\n\r\n"
        head = f"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n{framing}{separator}"
        message = _first_message(head.encode() + gzip.compress(b"hello"))
        assert message is not None
        assert (message.body, message.gap) == ("hello", "")

    @pytest.mark.parametrize("encoding", ["br", "zstd", "gzip, br"])
    def test_compression_that_is_not_supported(self, encoding: str) -> None:
        message = _first_message(self._response(b"\x8b\x01\x80hi\x03", encoding))
        assert message is not None
        assert message.gap == "Content-Encoding of the HTTP body is not supported"

    def test_decompression_bomb(self) -> None:
        body = gzip.compress(bytes(30 * 1024 * 1024))
        message = _first_message(self._response(body, "gzip"))
        assert message is not None
        assert len(message.body) < 4 * 1024 * 1024
        assert message.gap == "HTTP body expands past its limit of 2 MB"

    @pytest.mark.parametrize(
        "header",
        ["Content-Encoding: gzip",
         "Content-Encoding: br",
         "Transfer-Encoding: br"],
    )
    def test_response_without_a_body(self, header: str) -> None:
        head = f"HTTP/1.1 304 Not Modified\r\n{header}\r\n\r\n"
        message = _first_message(head.encode())
        assert message is not None
        assert (message.body, message.gap) == ("", "")

    @pytest.mark.parametrize(
        ("headers",
         "encode"),
        [
            (
                "Transfer-Encoding: gzip, chunked",
                lambda body: http_chunks(gzip.compress(body)),
            ),
            (
                "Transfer-Encoding: Deflate,Chunked",
                lambda body: http_chunks(zlib.compress(body)),
            ),
            (
                "Transfer-Encoding: x-gzip\r\nTransfer-Encoding: chunked",
                lambda body: http_chunks(gzip.compress(body)),
            ),
            ("Transfer-Encoding: gzip",
             gzip.compress),
            ("Transfer-Encoding: identity\r\nContent-Encoding: gzip",
             gzip.compress),
            (
                "Transfer-Encoding: gzip, chunked\r\nContent-Encoding: deflate",
                lambda body: http_chunks(gzip.compress(zlib.compress(body))),
            ),
            (
                "Content-Encoding: deflate, gzip",
                lambda body: gzip.compress(zlib.compress(body)),
            ),
            (
                "Transfer-Encoding:\r\n gzip,\r\n chunked",
                lambda body: http_chunks(gzip.compress(body)),
            ),
            ("Content-Encoding:\r\n gzip",
             gzip.compress),
            ("Server: a\r\n\tb\r\nContent-Encoding: gzip",
             gzip.compress),
        ],
    )
    def test_everything_that_the_headers_name_is_undone(
        self,
        headers: str,
        encode: Callable[[bytes],
                         bytes],
    ) -> None:
        head = f"HTTP/1.1 200 OK\r\n{headers}\r\n\r\n".encode()
        stream = head + encode(self.TEXT.encode()) + http_response("next")
        message = _first_message(stream)
        assert message is not None
        assert message.body == self.TEXT
        assert message.gap == ""
        assert _bodies(stream)[-1] == "next"

    def test_damage_does_not_keep_the_other_encoding_from_being_undone(self) -> None:
        body = gzip.compress(zlib.compress(self.TEXT.encode()))
        middle = len(body) // 2
        head = b"HTTP/1.1 200 OK\r\nContent-Encoding: deflate, gzip\r\n\r\n"
        message = _first_message(head + body[: middle] + body[middle + 300 :])
        assert message is not None
        assert message.body[: 1000] == self.TEXT[: 1000]
        assert message.gap == self.DAMAGED

    @pytest.mark.parametrize(
        "encoding",
        ["br",
         "br, chunked",
         "chunked, br",
         "chunked, chunked"],
    )
    def test_transfer_encoding_that_is_not_supported(self, encoding: str) -> None:
        head = f"HTTP/1.1 200 OK\r\nTransfer-Encoding: {encoding}\r\n\r\n".encode()
        message = _first_message(head + http_chunks(b"\x8b\x01\x80hi\x03"))
        assert message is not None
        assert message.gap == "Transfer-Encoding of the HTTP body is not supported"

    def test_encoding_that_was_applied_last_is_undone_first(self) -> None:
        head = b"HTTP/1.1 200 OK\r\nContent-Encoding: br, gzip\r\n\r\n"
        message = _first_message(head + gzip.compress(b"packed with br"))
        assert message is not None
        assert message.body == "packed with br"
        assert message.gap == "Content-Encoding of the HTTP body is not supported"

    def test_two_encodings_share_one_limit(self) -> None:
        body = gzip.compress(gzip.compress(bytes(30 * 1024 * 1024)))
        head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip, gzip\r\n\r\n"
        message = _first_message(head + body)
        assert message is not None
        assert len(message.body) < 2 * 1024 * 1024
        assert message.gap == "HTTP body expands past its limit of 1 MB"


class TestParseDns:
    def test_parse_dns_query(self) -> None:
        import dpkt

        dns = dpkt.dns.DNS()
        dns.id = 1234
        dns.qr = dpkt.dns.DNS_Q
        dns.opcode = dpkt.dns.DNS_QUERY
        q = dpkt.dns.DNS.Q()
        q.name = "example.com"
        q.type = dpkt.dns.DNS_A
        q.cls = dpkt.dns.DNS_IN
        dns.qd = [q]

        result = parse_dns(bytes(dns))
        assert result is not None
        assert len(result.queries) == 1
        assert result.queries[0].name == "example.com"
        assert result.queries[0].query_type == "A"
        assert result.is_response is False
        assert result.transaction_id == 1234

    def test_parse_txt_query(self) -> None:
        import dpkt

        dns = dpkt.dns.DNS()
        dns.id = 5678
        dns.qr = dpkt.dns.DNS_Q
        q = dpkt.dns.DNS.Q()
        q.name = "data.evil.com"
        q.type = dpkt.dns.DNS_TXT
        q.cls = dpkt.dns.DNS_IN
        dns.qd = [q]

        result = parse_dns(bytes(dns))
        assert result is not None
        assert result.queries[0].query_type == "TXT"
        assert (result.queries[0].name == "data.evil.com")

    @pytest.mark.parametrize(
        "payload",
        [
            b"\x00\x01",
            dns_query("www.corp.org")[:-3],
            dns_query("www.corp.org")[: 20],
            dns_query("www.corp.org")[: 12] + b"\xc0\x0c\x00\x01\x00\x01",
            bytes(4) + b"\xff\xff" + bytes(6),
        ],
        ids = [
            "short",
            "without class",
            "inside a label",
            "pointer",
            "missing questions",
        ],
    )
    def test_invalid_data_returns_none(self, payload: bytes) -> None:
        assert parse_dns(payload) is None

    def test_several_questions(self) -> None:
        first, second = dns_query("a.corp.org"), dns_query("b.corp.org", 16)
        payload = first[: 4] + b"\x00\x02" + first[6 :] + second[12 :]
        record = parse_dns(payload)
        assert record is not None
        assert [(query.name,
                 query.query_type) for query in record.queries] == [
                     ("a.corp.org",
                      "A"),
                     ("b.corp.org",
                      "TXT"),
                 ]

    def test_label_with_bytes_that_are_not_text(self) -> None:
        payload = dns_query("xxxxxx.evil.com").replace(
            b"xxxxxx",
            b"\xbe\xd0\xe9\xff\x01a"
        )
        record = parse_dns(payload)
        assert record is not None
        label, _, domain = record.queries[0].name.partition(".")
        assert len(label) == 6
        assert domain == "evil.com"

    def test_name_in_utf8(self) -> None:
        payload = dns_query("xxxx.corp.org").replace(b"xxxx", "\u00fcb".encode() + b"r")
        record = parse_dns(payload)
        assert record is not None
        assert record.queries[0].name == "\u00fcbr.corp.org"

    @pytest.mark.parametrize("kind", [16, 46, 65, 250])
    def test_records_behind_the_question_do_not_matter(self, kind: int) -> None:
        content = b"\x9f" * 12
        record = b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 60, len(content)) + content
        for message in (dns_query("www.corp.org"), dns_response("www.corp.org")):
            payload = message[: 6] + b"\x00\x01" + message[8 :] + record
            parsed = parse_dns(payload)
            assert parsed is not None
            assert [query.name for query in parsed.queries] == ["www.corp.org"]
            assert parsed.is_response == (message != dns_query("www.corp.org"))
