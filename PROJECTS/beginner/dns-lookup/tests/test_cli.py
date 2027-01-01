"""
ⒸAngelaMos | 2026
test_cli.py

End-to-end tests for the dnslookup commands

Runs each command through Typer's CliRunner against the scripted servers from
fake_network.py and checks what a person or a script sees: stdout, stderr,
the exit code, and the files that batch writes.

Tests:
  TestJsonOutput - every --json command prints complete JSON that parses, in color on a terminal
  TestExitCodes - failed lookups are shown and end with exit code 1
  TestTarget - a pasted name or address loses its white space, and an empty one is rejected
  TestRecordTypeOption - unknown record types are skipped or rejected, and each counts once
  TestServerOption - only an IP address is accepted as a server
  TestBatch - columns, narrow terminals, failed cells, --output, and the JSON array
  TestBatchFiles - lists that cannot be read and results that cannot be written
  TestShownValues - version, headings, tables, TTLs, times, dates, and the first name servers
  TestLongValues - tables wrap a value that does not fit and never cut it off
  TestRecipes - every shortcut in the justfile runs a command that exists
  TestTraceView - zone labels, failed hops, and the final line of a trace
  TestUntrustedText - remote text reaches the terminal exactly as it was sent
  TestControlCharacters - remote text cannot send commands to the terminal

Connects to:
  cli.py - app is run through the run fixture in conftest.py
  output.py - both consoles, print_json, and all table output exercised here
  resolver.py - imports the result classes to print them with hostile text
  whois_reader.py - READING_TIME is set low for a reply that takes far longer to read
  __init__.py - imports __version__ for the test of --version
"""

import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable
from io import StringIO
from itertools import count
from pathlib import Path

import dns.message
import dns.rcode
import dns.rdatatype
import dns.reversename
import pytest
from typer.testing import Result

from dnslookup import __version__, output, whois_reader
from dnslookup.output import (
    PlainConsole,
    console,
    error_console,
    plain,
    print_batch_results,
    print_json,
    print_results_table,
    print_summary,
    print_trace_result,
)
from dnslookup.resolver import (
    ALL_RECORD_TYPES,
    DNSRecord,
    DNSResult,
    RecordType,
    TraceHop,
    TraceResult,
)
from tests.fake_network import (
    SLOW_REPLY,
    SYSTEM_RESOLVER,
    WHOIS_REGISTRY,
    FakeNetwork,
    Replies,
    Server,
    answers,
    delegates,
    replies,
)


Run = Callable[..., Result]
DomainFile = Callable[..., str]
Just = Callable[..., list[str]]
Show = Callable[[str], str]

PROJECT_ROOT = Path(__file__).resolve().parents[1]

COLOR_TERMINAL = {"FORCE_COLOR": "1", "NO_COLOR": "", "TERM": "xterm-256color"}

ROOT = "198.41.0.4"
REGISTRY = "192.0.2.1"
NS1 = "192.0.2.11"
NS2 = "192.0.2.12"

TARGETS = {
    "query": "example.com",
    "trace": "www.shop.test",
    "reverse": "203.0.113.11",
    "whois": "https://example.com/about",
}

LONG_TXT = (
    "v=spf1 include:_spf.example.com include:mail.example.net include:relay.example.org "
    "ip4:203.0.113.0/24 ip4:198.51.100.0/24 ~all"
)
LONG_NAME = f"host-{'a' * 50}.pool-{'b' * 50}.customers.example.net"
LONG_ADDRESS = "2001:db8:1111:2222:3333:4444:5555:6666"
LONG_KEY = f"v=DKIM1;k=rsa;p={'MIIBIjANBgkqhkiG9w0B' * 11}"
LONG_WORD = "a" * 60_000
LONG_NUMBER = f"{'1' * 60_000}a"
SOA_DATA = "300 IN SOA ns1.shop.test. admin.shop.test. 1 7200 3600 1209600 300"
MARKUP = "[/] [hidden] [bold]x[/bold] :b: 2001:db8:1:b::10"
ASCII_CONTROLS = "\x1b]0;owned\x07\x1b[2J\x1b[31m"
CONTROLS = f"{ASCII_CONTROLS}\x9b2J\u202eknaB"
RAW_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202e]")

RECORDS = f"""
example.com. 300 IN A 203.0.113.10
example.com. 300 IN A 203.0.113.11
example.com. 300 IN MX 10 mx1.example.com.
example.com. 300 IN MX 20 mx2.example.com.
example.com. 300 IN TXT "{LONG_TXT}"
nomail.example. 300 IN A 203.0.113.13
nomail.example. 300 IN MX 0 .
key.example. 300 IN TXT "{LONG_KEY}"
v6.example. 300 IN AAAA 2001:db8:1:b::10
markup.example. 300 IN TXT "{MARKUP}"
ho[/]st.example. 300 IN A 203.0.113.12
11.113.0.203.in-addr.arpa. 300 IN PTR {LONG_NAME}.
12.113.0.203.in-addr.arpa. 300 IN PTR ho[/]st.example.
{dns.reversename.from_address(LONG_ADDRESS)} 300 IN PTR {LONG_NAME}.
"""
WHOIS = f"""Domain Name: EXAMPLE.COM
Registrar: Example Registrar, Inc.
Creation Date: 1995-08-14T04:00:00Z
Domain Status: clientTransferProhibited (https://www.icann.org/epp#clientTransferProhibited)
Domain Status: clientDeleteProhibited (https://www.icann.org/epp#clientDeleteProhibited)
Registrant Organization: Acme {MARKUP} Ltd
Name Server: NS1.EXAMPLE.NET
"""
HOSTILE_WHOIS = f"""Domain Name: HOSTILE.COM
Registrar: Registrar {CONTROLS}
Domain Status: Status {CONTROLS}
Registrant Organization: Registrant {CONTROLS}
Registrant Country: Country {CONTROLS}
Name Server: ns1.example.net{CONTROLS}
DNSSEC: unsigned{CONTROLS}
"""


def table_cells(text: str) -> list[list[str]]:
    """
    Split a rendered table into its rows of cells
    """
    rows = [
        line.split("│")[1 :-1] for line in text.splitlines() if line.startswith("│")
    ]
    return [[cell.strip() for cell in row] for row in rows]


def table_column(text: str, index: int) -> str:
    """
    Join the lines of a column below its header, as a value that was wrapped takes several
    """
    return "".join(row[index] for row in table_cells(text)[1 :])


def zone_labels(text: str) -> list[str]:
    """
    Take the first level out of a rendered trace, which has one branch per zone
    """
    return re.findall(r"^[├└]── (.+)", text, re.MULTILINE)


@pytest.fixture(autouse = True)
def servers(network: FakeNetwork, whois_replies: dict[str, str]) -> None:
    """
    Script the system resolver, a healthy trace path, and one WHOIS reply
    """
    network.servers[SYSTEM_RESOLVER] = answers(RECORDS)
    network.servers[ROOT] = delegates({"test.": {"ns.nic.test.": REGISTRY}})
    network.servers[REGISTRY] = delegates(
        {"shop.test.": {
            "ns1.shop.test.": NS1,
            "ns2.shop.test.": NS2
        }}
    )
    network.servers[NS1] = answers(
        f"""
        www.shop.test. 300 IN A 203.0.113.50
        shop.test. 300 IN TXT "{LONG_TXT} {MARKUP}"
        """,
        authoritative = True,
    )
    whois_replies["example.com"] = WHOIS


@pytest.fixture
def domain_file(tmp_path: Path) -> DomainFile:
    """
    Write a domain list for the batch command and return its path
    """
    def write(*lines: str) -> str:
        """
        Write one entry per line and return the path of the file
        """
        path = tmp_path / "domains.txt"
        path.write_text("\n".join(lines) + "\n", encoding = "utf-8")
        return str(path)

    return write


class TestJsonOutput:
    """
    Tests for the --json flag
    """
    @pytest.fixture
    def on_terminal(self, monkeypatch: pytest.MonkeyPatch) -> Show:
        """
        Prints JSON on a stand-in for a color terminal and returns what arrives there
        """
        class Terminal(StringIO):
            """
            Text buffer that claims to be a terminal
            """
            def isatty(self) -> bool:
                return True

        def show(payload: str) -> str:
            """
            Print to a terminal that nothing else is written to
            """
            terminal = Terminal()
            monkeypatch.setattr(sys, "stdout", terminal)
            monkeypatch.setattr(output, "console", PlainConsole())
            print_json(payload)
            return terminal.getvalue()

        for variable, value in COLOR_TERMINAL.items():
            monkeypatch.setenv(variable, value)

        return show

    def test_query(self, run: Run) -> None:
        """
        A TXT value wider than the terminal survives unchanged
        """
        result = run("query", "example.com", "--type", "TXT", "--json")
        assert json.loads(result.stdout)["records"][0]["value"] == f'"{LONG_TXT}"'

    def test_reverse(self, run: Run) -> None:
        """
        A hostname wider than the terminal survives unchanged
        """
        result = run("reverse", "203.0.113.11", "--json")
        assert json.loads(result.stdout)["records"][0]["value"] == LONG_NAME

    def test_trace(self, run: Run) -> None:
        """
        A long final answer survives unchanged
        """
        result = run("trace", "shop.test", "--type", "TXT", "--json")
        assert json.loads(result.stdout)["final_answer"] == f'"{LONG_TXT} {MARKUP}"'

    def test_batch(self, run: Run, domain_file: DomainFile) -> None:
        """
        Every domain of a batch is in the array with its full values
        """
        path = domain_file("example.com", "v6.example")
        result = run("batch", path, "--type", "TXT", "--json")
        data = json.loads(result.stdout)
        assert [entry["domain"] for entry in data] == ["example.com", "v6.example"]
        assert data[0]["records"][0]["value"] == f'"{LONG_TXT}"'

    def test_whois(self, run: Run) -> None:
        """
        Long status lines and names in brackets survive unchanged
        """
        data = json.loads(run("whois", "example.com", "--json").stdout)
        assert data["registrant"] == f"Acme {MARKUP} Ltd"
        assert data["status"][0].endswith(
            "(https://www.icann.org/epp#clientTransferProhibited)"
        )

    def test_query_has_every_field(self, run: Run, network: FakeNetwork) -> None:
        """
        A script finds each fact under its own name, also one that the table leaves out
        """
        network.servers["192.0.2.99"] = answers(RECORDS)
        options = ["--type", "MX", "--server", "192.0.2.99", "--json"]
        data = json.loads(run("query", "example.com", *options).stdout)
        assert data.pop("query_time_ms") >= 0
        assert data.pop("records") == [
            {
                "type": "MX",
                "value": "mx1.example.com",
                "ttl": 300,
                "priority": 10
            },
            {
                "type": "MX",
                "value": "mx2.example.com",
                "ttl": 300,
                "priority": 20
            },
        ]
        assert data == {
            "domain": "example.com",
            "errors": [],
            "nameserver": "192.0.2.99"
        }

    def test_trace_has_every_field(self, run: Run) -> None:
        """
        A script can follow the whole path, and only the last server has the answer
        """
        data = json.loads(run("trace", "www.shop.test", "--json").stdout)
        assert data.pop("hops") == [
            {
                "zone": ".",
                "server": "a.root-servers.net",
                "server_ip": ROOT,
                "response": "Referred to test servers",
                "is_authoritative": False,
            },
            {
                "zone": "test",
                "server": "ns.nic.test",
                "server_ip": REGISTRY,
                "response": "Referred to shop.test servers",
                "is_authoritative": False,
            },
            {
                "zone": "shop.test",
                "server": "ns1.shop.test",
                "server_ip": NS1,
                "response": "A: 203.0.113.50",
                "is_authoritative": True,
            },
        ]
        assert data == {
            "domain": "www.shop.test",
            "final_answer": "203.0.113.50",
            "error": None
        }

    def test_warning_goes_to_stderr(self, run: Run) -> None:
        """
        A skipped record type is mentioned without touching the JSON
        """
        result = run("query", "example.com", "--type", "A,SRV", "--json")
        assert len(json.loads(result.stdout)["records"]) == 2
        assert "Unknown record type 'SRV'" in result.stderr

    def test_forced_color_does_not_reach_a_pipe(self, domain_file: DomainFile) -> None:
        """
        FORCE_COLOR colors terminals, not JSON that another program reads
        """
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "dnslookup",
                "batch",
                domain_file("# none"),
                "--json"
            ],
            env = os.environ | COLOR_TERMINAL,
            capture_output = True,
            text = True,
            check = True,
        )
        assert result.stdout == "[]\n"

    def test_terminal_gets_json_in_color(self, on_terminal: Show) -> None:
        """
        A text, a number, and a bracket can be told apart at a glance
        """
        assert on_terminal('{"ttl": 300}') == (
            "\x1b[1m{\x1b[0m"
            '\x1b[32m"ttl"\x1b[0m: '
            "\x1b[1;36m300\x1b[0m"
            "\x1b[1m}\x1b[0m\n"
        )

    def test_text_in_json_has_one_color(self, on_terminal: Show) -> None:
        """
        A quote, a bracket, or a number in a value does not end the text it is in
        """
        value = json.dumps(f'"{MARKUP}" {{300}} \\')
        assert f"\x1b[32m{value}\x1b[0m" in on_terminal(f'{{"value": {value}}}')

    def test_terminal_gets_unwrapped_json(self, on_terminal: Show) -> None:
        """
        On a terminal only color codes may be added to the text
        """
        payload = json.dumps({"value": f"{LONG_TXT} {MARKUP}"}, indent = 2)
        shown = on_terminal(payload)
        assert re.sub(r"\x1b\[[\d;]*m", "", shown) == f"{payload}\n"

    @pytest.mark.parametrize("word", [LONG_WORD, LONG_NUMBER])
    def test_word_that_ends_in_a_backslash_is_colored_at_once(
        self,
        on_terminal: Show,
        word: str
    ) -> None:
        """
        In JSON such a text ends in two backslashes and a quote, which looks like a text that goes on
        """
        payload = json.dumps({"domain": f"{word}\\"})
        start = time.process_time()
        shown = on_terminal(payload)
        assert time.process_time() - start < 5
        assert word in shown


class TestExitCodes:
    """
    Tests for how each command reports a lookup that failed
    """
    def test_success(self, run: Run) -> None:
        """
        A lookup that found its records exits with 0
        """
        assert run("query", "example.com", "--type", "A").exit_code == 0

    def test_missing_record_type_is_a_success(self, run: Run) -> None:
        """
        A domain without the requested type was still looked up correctly
        """
        result = run("query", "example.com", "--type", "CNAME")
        assert result.exit_code == 0
        assert "No records found for example.com" in result.stdout
        assert re.search(r"No records found \(\d+ms\)", result.stdout)

    @pytest.mark.parametrize(
        ("server",
         "reason"),
        [
            (replies(rcode = dns.rcode.SERVFAIL),
             "SERVFAIL"),
            (replies(rcode = dns.rcode.NXDOMAIN),
             "does not exist"),
            (
                delegates({"com.": {
                    "ns.nic.com.": REGISTRY
                }}),
                "only refers to other servers"
            ),
        ],
        ids = ["servfail",
               "nxdomain",
               "referral"],
    )
    def test_failed_query(
        self,
        run: Run,
        network: FakeNetwork,
        server: Server,
        reason: str
    ) -> None:
        """
        A failure prints its reason and never the claim that no records exist
        """
        network.servers[SYSTEM_RESOLVER] = server
        result = run("query", "example.com", "--type", "A")
        assert result.exit_code == 1
        assert "No records found" not in result.stdout
        assert reason in result.stdout

    def test_failed_reverse(self, run: Run, network: FakeNetwork) -> None:
        """
        A timeout is not reported as a missing PTR record
        """
        del network.servers[SYSTEM_RESOLVER]
        result = run("reverse", "203.0.113.11", "--timeout", "0.01", width = 200)
        assert result.exit_code == 1
        assert "timed out" in result.stdout
        assert "No PTR record found" not in result.stdout

    def test_failed_trace(self, run: Run) -> None:
        """
        A trace that ends without an answer exits with 1
        """
        assert run("trace", "missing.shop.test").exit_code == 1

    def test_failed_whois(self, run: Run, whois_replies: dict[str, str]) -> None:
        """
        A domain without WHOIS data exits with 1, and no empty table follows the reason
        """
        whois_replies["missing.com"] = 'No match for "MISSING.COM".'
        result = run("whois", "missing.com")
        assert result.exit_code == 1
        assert "No match for" in result.stdout
        assert table_cells(result.stdout) == []

    def test_whois_reply_that_takes_too_long(
        self,
        monkeypatch: pytest.MonkeyPatch,
        run: Run,
        whois_replies: Replies
    ) -> None:
        """
        A reply that nobody can read in time is a failed lookup like any other
        """
        monkeypatch.setattr(whois_reader, "READING_TIME", 0.5)
        whois_replies["company.eu"] = SLOW_REPLY
        result = run("whois", "company.eu", "--json")
        assert result.exit_code == 1
        assert json.loads(result.stdout)["error"] == (
            f"{WHOIS_REGISTRY} gave no usable answer: its reply takes too long to read"
        )

    @pytest.mark.parametrize("flags", [[], ["--json"]])
    def test_failed_batch(
        self,
        run: Run,
        domain_file: DomainFile,
        flags: list[str]
    ) -> None:
        """
        One failed domain is counted on stderr and the others are still shown
        """
        path = domain_file("example.com", "missing.example")
        result = run("batch", path, "--type", "A", *flags)
        assert result.exit_code == 1
        assert "203.0.113.10" in result.stdout
        assert "The DNS query name does not exist: missing.example." in result.stdout
        assert "1 of 2 domains had errors" in result.stderr


class TestTarget:
    """
    Tests for the name or address that every command but batch is given
    """
    @pytest.mark.parametrize("space", [" ", "\t", "\r\n", "\N{NO-BREAK SPACE}"])
    @pytest.mark.parametrize(("command", "target"), TARGETS.items())
    def test_white_space_around_it_is_dropped(
        self,
        run: Run,
        command: str,
        target: str,
        space: str
    ) -> None:
        """
        A target that was copied from a web page or a file is found all the same
        """
        result = run(command, f"{space}{target}{space}", "--json")
        assert result.exit_code == 0
        assert json.loads(result.stdout)["domain"] == target

    @pytest.mark.parametrize("target", ["", " \N{NO-BREAK SPACE}\n"])
    @pytest.mark.parametrize("command", TARGETS)
    def test_empty_one_is_rejected(
        self,
        run: Run,
        network: FakeNetwork,
        command: str,
        target: str
    ) -> None:
        """
        A script with an empty variable gets an error and not the records of the root
        """
        result = run(command, target)
        assert result.exit_code == 2
        assert "it is empty" in result.stderr
        assert network.queries == []


class TestRecordTypeOption:
    """
    Tests for the --type option of query, batch, and trace
    """
    def test_only_unknown_types_is_rejected(
        self,
        run: Run,
        network: FakeNetwork
    ) -> None:
        """
        A question the tool cannot ask is refused before anything is sent
        """
        result = run("query", "example.com", "--type", "SRV")
        assert result.exit_code == 2
        assert "'SRV' has no supported record type" in result.stderr
        assert "skipping" not in result.stderr
        assert network.queries == []

    def test_only_unknown_types_is_rejected_by_batch(
        self,
        run: Run,
        network: FakeNetwork,
        domain_file: DomainFile
    ) -> None:
        """
        The batch command applies the same rule
        """
        result = run("batch", domain_file("example.com"), "--type", "SRV,CAA")
        assert result.exit_code == 2
        assert network.queries == []

    def test_known_types_are_kept(self, run: Run, network: FakeNetwork) -> None:
        """
        One unknown type in a list does not stop the others
        """
        result = run("query", "example.com", "--type", "SRV,mx", "--json")
        assert result.exit_code == 0
        assert {record["type"]
                for record in json.loads(result.stdout)["records"]} == {"MX"}
        assert len(network.queries) == 1

    def test_type_that_is_named_twice_counts_once(
        self,
        run: Run,
        network: FakeNetwork
    ) -> None:
        """
        Neither the servers nor the reader of the output get to see the repetition
        """
        result = run("query", "example.com", "--type", "MX,srv,mx, MX,SRV")
        assert len(network.queries) == 1
        assert "Found 2 record(s)" in result.stdout
        assert result.stderr.count("Unknown record type 'SRV'") == 1

    @pytest.mark.parametrize("space", [" ", "\N{NO-BREAK SPACE}"])
    @pytest.mark.parametrize(
        ("command",
         "record_type",
         "asked"),
        [
            ("query",
             "MX",
             ["MX"]),
            ("query",
             "ALL",
             ALL_RECORD_TYPES),
            ("trace",
             "TXT",
             ["TXT"]),
        ],
    )
    def test_white_space_around_it_is_dropped(
        self,
        run: Run,
        network: FakeNetwork,
        command: str,
        record_type: str,
        asked: list[str],
        space: str
    ) -> None:
        """
        A type that was copied from a table is the one in the table
        """
        run(command, "shop.test", "--type", f"{space}{record_type}{space}")
        types = [query.message.question[0].rdtype for query in network.queries]
        assert {dns.rdatatype.to_text(rdtype) for rdtype in types} == set(asked)

    @pytest.mark.parametrize("record_type", ["NOPE", "A,MX", "TYPE99999"])
    def test_type_that_dns_does_not_have_is_rejected_by_trace(
        self,
        run: Run,
        network: FakeNetwork,
        record_type: str
    ) -> None:
        """
        A trace asks for a single type, and anything else is an invalid option
        """
        result = run("trace", "www.shop.test", "--type", record_type)
        assert result.exit_code == 2
        assert f"'{record_type}' is not a DNS record type" in result.stderr
        assert network.queries == []

    def test_type_without_a_table_column_can_be_traced(
        self,
        run: Run,
        network: FakeNetwork
    ) -> None:
        """
        A trace is not limited to the types that query and batch know
        """
        network.servers[NS1] = replies(
            answer = 'shop.test. 300 IN CAA 0 issue "ca.example"'
        )
        result = run("trace", "shop.test", "--type", "caa")
        assert result.exit_code == 0
        assert 'CAA: 0 issue "ca.example"' in result.stdout


class TestServerOption:
    """
    Tests for the --server option of query, reverse, and batch
    """
    @pytest.mark.parametrize(
        "server",
        ["dns.google",
         "https://dns.google/dns-query",
         "8.8.8",
         ""]
    )
    @pytest.mark.parametrize("command", ["query", "reverse", "batch"])
    def test_only_an_ip_address_is_accepted(
        self,
        run: Run,
        network: FakeNetwork,
        domain_file: DomainFile,
        command: str,
        server: str
    ) -> None:
        """
        A server that cannot be asked is refused in one line and never replaced silently
        """
        target = domain_file("example.com") if command == "batch" else "203.0.113.11"
        result = run(command, target, "--server", server)
        assert result.exit_code == 2
        message = " ".join(result.stderr.replace("│", " ").split())
        assert f"'{server}' is not an IP address" in message
        assert network.queries == []

    @pytest.mark.parametrize("space", ["", " ", "\N{NO-BREAK SPACE}"])
    @pytest.mark.parametrize("server", ["192.0.2.99", "2001:db8::53"])
    @pytest.mark.parametrize("command", ["query", "reverse", "batch"])
    def test_ip_address_is_asked(
        self,
        run: Run,
        network: FakeNetwork,
        domain_file: DomainFile,
        command: str,
        server: str,
        space: str
    ) -> None:
        """
        Both kinds of address work, with or without white space, and no other server is asked
        """
        network.servers[server] = answers(RECORDS)
        target = {
            "query": "example.com",
            "reverse": "203.0.113.11",
            "batch": domain_file("example.com"),
        }[command]
        result = run(command, target, "--server", f"{space}{server}{space}")
        assert result.exit_code == 0
        assert {query.server for query in network.queries} == {server}


class TestBatch:
    """
    Tests for the batch command
    """
    @pytest.mark.parametrize(
        ("record_types",
         "header",
         "cells"),
        [
            ("AAAA",
             ["AAAA"],
             ["1"]),
            ("TXT",
             ["TXT"],
             ["-"]),
            ("A",
             ["A"],
             ["-"]),
            ("mx,AAAA,A",
             ["MX",
              "AAAA",
              "A"],
             ["-",
              "1",
              "-"]),
        ],
    )
    def test_columns_match_the_requested_types(
        self,
        run: Run,
        domain_file: DomainFile,
        record_types: str,
        header: list[str],
        cells: list[str]
    ) -> None:
        """
        The table has one column per requested type, in the order it was given
        """
        result = run("batch", domain_file("v6.example"), "--type", record_types)
        rows = table_cells(result.stdout)
        assert rows[0] == ["Domain", *header, "Time"]
        assert rows[1][:-1] == ["v6.example", *cells]

    def test_cells_show_an_address_or_a_count(
        self,
        run: Run,
        domain_file: DomainFile
    ) -> None:
        """
        A shows the first address and every other type shows how many there are
        """
        result = run("batch", domain_file("example.com"), "--type", "A,MX")
        assert table_cells(result.stdout)[1][:-1] == [
            "example.com",
            "203.0.113.10",
            "2"
        ]

    def test_failed_lookup_is_not_shown_as_no_records(
        self,
        run: Run,
        network: FakeNetwork,
        domain_file: DomainFile
    ) -> None:
        """
        A type whose query failed is marked and its reason is listed
        """
        healthy = answers(RECORDS)
        failing = replies(rcode = dns.rcode.SERVFAIL)

        def fail_for_mx(query: dns.message.Message) -> dns.message.Message | None:
            asked_for_mx = query.question[0].rdtype == dns.rdatatype.MX
            return failing(query) if asked_for_mx else healthy(query)

        network.servers[SYSTEM_RESOLVER] = fail_for_mx
        result = run(
            "batch",
            domain_file("example.com"),
            "--type",
            "A,MX,CNAME",
            width = 200
        )
        assert table_cells(result.stdout)[1][:-1] == [
            "example.com",
            "203.0.113.10",
            "err",
            "-"
        ]
        assert "example.com: MX: All nameservers failed" in result.stdout

    def test_all_types_fit_in_80_columns(
        self,
        run: Run,
        domain_file: DomainFile
    ) -> None:
        """
        No header or count is cut off when every type is requested
        """
        result = run("batch", domain_file("example.com"), "--type", "ALL")
        rows = table_cells(result.stdout)
        assert rows[0] == [
            "Domain",
            "A",
            "AAAA",
            "MX",
            "NS",
            "TXT",
            "CNAME",
            "SOA",
            "Time"
        ]
        assert rows[1][:-1] == [
            "example.com",
            "203.0.113.10",
            "-",
            "2",
            "-",
            "1",
            "-",
            "-"
        ]

    def test_widest_cells_fit_in_80_columns(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str]
    ) -> None:
        """
        The longest address and lookups that ran out of time leave the domain in one piece
        """
        monkeypatch.setattr(console, "size", (80, 25))
        others = [other for other in ALL_RECORD_TYPES if other != RecordType.A]
        result = DNSResult(
            domain = "example.com",
            records = [DNSRecord(RecordType.A,
                                 "192.168.100.200",
                                 300)],
            query_time_ms = 10002,
            failed_types = others,
        )
        print_batch_results([result], ALL_RECORD_TYPES, elapsed_ms = 0)
        assert table_cells(capsys.readouterr().out)[1] == [
            "example.com",
            "192.168.100.200",
            *["err"] * len(others),
            "10.0s"
        ]

    @pytest.mark.parametrize("width", [70, 60, 40])
    def test_domain_is_readable_on_a_narrow_terminal(
        self,
        run: Run,
        domain_file: DomainFile,
        width: int
    ) -> None:
        """
        Columns run off on the right, and those that are left are shown in full
        """
        path = domain_file("example.com")
        result = run("batch", path, "--type", "ALL", width = width)
        rows = table_cells(result.stdout)
        assert rows[0][: 3] == ["Domain", "A", "AAAA"]
        assert rows[1][: 3] == ["example.com", "203.0.113.10", "-"]

    def test_output_and_json_together(
        self,
        run: Run,
        domain_file: DomainFile,
        tmp_path: Path
    ) -> None:
        """
        Both flags are honored and stdout stays valid JSON
        """
        target = tmp_path / "results.json"
        path = domain_file("example.com", "v6.example")
        result = run("batch", path, "--type", "A", "--json", "--output", str(target))
        assert json.loads(target.read_text()) == json.loads(result.stdout)
        assert "Results saved to" in result.stderr

    def test_output_alone(
        self,
        run: Run,
        domain_file: DomainFile,
        tmp_path: Path
    ) -> None:
        """
        Results go to the file and not to the terminal
        """
        target = tmp_path / "results.json"
        path = domain_file("example.com", "v6.example")
        result = run("batch", path, "--type", "A", "--output", str(target))
        assert [entry["domain"] for entry in json.loads(target.read_text())] == [
            "example.com",
            "v6.example",
        ]
        assert "203.0.113.10" not in result.stdout

    def test_file_without_domains(
        self,
        run: Run,
        domain_file: DomainFile,
        tmp_path: Path
    ) -> None:
        """
        An empty list gives an empty array, so a script never reads a stale file
        """
        target = tmp_path / "results.json"
        target.write_text("stale")
        path = domain_file("# nothing here", "")
        result = run("batch", path, "--json", "--output", str(target))
        assert result.exit_code == 0
        assert json.loads(result.stdout) == []
        assert json.loads(target.read_text()) == []
        assert "No domains found" in result.stderr
        assert run("batch", path).stdout == ""

    def test_usual_types_are_asked_for_by_default(
        self,
        run: Run,
        domain_file: DomainFile
    ) -> None:
        """
        A list without further options shows where the web and mail of each domain are
        """
        result = run("batch", domain_file("example.com"))
        assert table_cells(result.stdout)[0] == ["Domain", "A", "MX", "NS", "Time"]

    def test_one_domain_is_still_an_array(
        self,
        run: Run,
        domain_file: DomainFile,
        tmp_path: Path
    ) -> None:
        """
        A script can loop over the results however short the list is
        """
        target = tmp_path / "results.json"
        path = domain_file("example.com")
        result = run("batch", path, "--type", "A", "--json", "--output", str(target))
        assert [entry["domain"]
                for entry in json.loads(result.stdout)] == ["example.com"]
        assert json.loads(target.read_text()) == json.loads(result.stdout)

    def test_null_mx_is_not_counted_as_a_mail_server(
        self,
        run: Run,
        domain_file: DomainFile
    ) -> None:
        """
        A domain that says it accepts no mail has no mail server in the table
        """
        result = run("batch", domain_file("nomail.example"), "--type", "A,MX")
        assert table_cells(result.stdout)[1][:-1] == [
            "nomail.example",
            "203.0.113.13",
            "-"
        ]

    def test_footer_shows_the_time_of_the_whole_run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        run: Run,
        domain_file: DomainFile
    ) -> None:
        """
        Lookups that ran at the same time are not added up
        """
        clock = count()
        monkeypatch.setattr(time, "perf_counter", lambda: next(clock) / 1000)
        result = run("batch", domain_file(*["example.com"] * 100), "--type", "A")
        in_each_row = [row[-1] for row in table_cells(result.stdout)[1 :]]
        added_up = sum(int(shown.removesuffix("ms")) for shown in in_each_row)
        footer = re.search(r"100 domains, 200 total records in (\d+)ms", result.stdout)
        assert footer
        assert 200 < int(footer[1]) < added_up


class TestBatchFiles:
    """
    Tests for the files that the batch command reads and writes
    """
    @pytest.fixture(autouse = True)
    def folder(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """
        Work in an empty folder, where every path is short enough to fit on one line
        """
        monkeypatch.chdir(tmp_path)

    @pytest.mark.parametrize("path", ["missing.txt", "."])
    def test_unreadable_list_is_named(self, run: Run, path: str) -> None:
        """
        A list that does not exist or is a folder is an error and not an empty list
        """
        result = run("batch", path)
        assert result.exit_code == 1
        assert f"Error: Cannot read {path}: " in result.stderr

    def test_list_without_read_permission_is_named(self, run: Run) -> None:
        """
        A protected list is reported in the same way as a missing one
        """
        path = Path("protected.txt")
        path.touch(mode = 0)
        if os.access(path, os.R_OK):
            pytest.skip("this user may read every file")
        result = run("batch", "protected.txt")
        assert result.exit_code == 1
        assert "Error: Cannot read protected.txt: " in result.stderr

    def test_undecodable_line_is_named(self, run: Run, network: FakeNetwork) -> None:
        """
        A list in another encoding is refused as a whole before anything is sent
        """
        Path("latin.txt").write_bytes("example.com\n# Café\n".encode("latin-1"))
        result = run("batch", "latin.txt")
        assert result.exit_code == 1
        assert "Cannot read latin.txt: line 2 is not valid UTF-8" in result.stderr
        assert network.queries == []

    def test_byte_order_mark_is_not_part_of_the_first_line(self, run: Run) -> None:
        """
        A list saved by a Windows editor starts with a mark that no domain contains
        """
        Path("exported.txt").write_bytes("\ufeff# list\r\nexample.com\r\n".encode())
        result = run("batch", "exported.txt", "--type", "A", "--json")
        assert [entry["domain"]
                for entry in json.loads(result.stdout)] == ["example.com"]

    @pytest.mark.parametrize(
        "separator",
        ["\N{LINE SEPARATOR}",
         "\N{NEXT LINE}",
         "\N{FORM FEED}"],
        ids = ["line separator",
               "next line",
               "form feed"],
    )
    def test_comment_reaches_to_the_end_of_its_line(
        self,
        run: Run,
        separator: str
    ) -> None:
        """
        Only a line break ends a line, whatever else Unicode counts as one
        """
        text = f"# new clients{separator}see ticket 42\nexample.com\n"
        Path("notes.txt").write_text(text, encoding = "utf-8")
        result = run("batch", "notes.txt", "--type", "A", "--json")
        assert [entry["domain"]
                for entry in json.loads(result.stdout)] == ["example.com"]

    @pytest.mark.parametrize(
        "output",
        [
            "missing/results.json",
            ".",
            "domains.txt/results.json",
            f"{'a' * 300}.json",
        ],
        ids = ["missing folder",
               "folder",
               "file as a folder",
               "name too long"],
    )
    def test_unusable_output_path_is_refused_before_the_lookups(
        self,
        run: Run,
        network: FakeNetwork,
        domain_file: DomainFile,
        output: str
    ) -> None:
        """
        A mistyped path costs one line and not the time of a whole batch
        """
        path = domain_file("example.com")
        result = run("batch", path, "--output", output, width = 400)
        assert result.exit_code == 1
        assert f"Error: Cannot write {output}: " in result.stderr
        assert network.queries == []

    @pytest.mark.parametrize("mode", [0o000, 0o600, 0o500])
    def test_protected_output_folder_is_refused_before_the_lookups(
        self,
        run: Run,
        network: FakeNetwork,
        domain_file: DomainFile,
        mode: int
    ) -> None:
        """
        A new file needs a folder that may be both searched and written
        """
        folder = Path("protected")
        folder.mkdir()
        folder.chmod(mode)
        if os.access(folder, os.W_OK | os.X_OK):
            pytest.skip("this user may write to every folder")
        path = domain_file("example.com")
        result = run("batch", path, "--output", "protected/results.json")
        folder.chmod(0o700)
        assert result.exit_code == 1
        assert "Error: Cannot write protected/results.json: " in result.stderr
        assert network.queries == []

    @pytest.mark.parametrize("mode", [0o000, 0o400])
    def test_protected_output_file_is_refused_before_the_lookups(
        self,
        run: Run,
        network: FakeNetwork,
        domain_file: DomainFile,
        mode: int
    ) -> None:
        """
        Results that cannot be replaced are reported like any other unusable path
        """
        target = Path("results.json")
        target.touch(mode)
        if os.access(target, os.W_OK):
            pytest.skip("this user may write to every file")
        result = run("batch", domain_file("example.com"), "--output", "results.json")
        assert result.exit_code == 1
        assert "Error: Cannot write results.json: " in result.stderr
        assert network.queries == []

    def test_output_file_needs_no_read_permission(
        self,
        run: Run,
        domain_file: DomainFile
    ) -> None:
        """
        Only write access matters for a file that the results go to
        """
        target = Path("results.json")
        target.touch(mode = 0o200)
        path = domain_file("example.com")
        result = run("batch", path, "--type", "A", "--output", "results.json")
        target.chmod(0o600)
        assert result.exit_code == 0
        assert [entry["domain"]
                for entry in json.loads(target.read_text())] == ["example.com"]

    def test_path_of_the_results_stands_out(self, domain_file: DomainFile) -> None:
        """
        Whoever waits for a batch wants to know where its results are
        """
        path = domain_file("# none")
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "dnslookup",
                "batch",
                path,
                "--output",
                "results.json"
            ],
            env = os.environ | COLOR_TERMINAL,
            capture_output = True,
            text = True,
            check = True,
        )
        assert "Results saved to \x1b[35mresults.json\x1b[0m" in result.stderr

    def test_results_that_cannot_be_saved_are_printed(
        self,
        run: Run,
        network: FakeNetwork,
        domain_file: DomainFile
    ) -> None:
        """
        A finished batch is not lost if its folder is gone by the time it is written
        """
        folder = Path("results")
        folder.mkdir()
        healthy = answers(RECORDS)

        def answer_without_folder(
            query: dns.message.Message
        ) -> dns.message.Message | None:
            if folder.exists():
                folder.rmdir()
            return healthy(query)

        network.servers[SYSTEM_RESOLVER] = answer_without_folder
        path = domain_file("example.com")
        result = run("batch", path, "--output", "results/results.json")
        assert result.exit_code == 1
        assert "Error: Cannot write results/results.json: " in result.stderr
        assert [entry["domain"]
                for entry in json.loads(result.stdout)] == ["example.com"]


class TestShownValues:
    """
    Tests for values that are shown in another form than they arrive in
    """
    @pytest.mark.parametrize("option", ["--version", "-v"])
    def test_version(self, run: Run, option: str) -> None:
        """
        The version is all that is printed, and no command is needed for it
        """
        result = run(option)
        assert result.exit_code == 0
        assert result.stdout == f"dnslookup version {__version__}\n"

    @pytest.mark.parametrize(
        ("command",
         "heading"),
        [
            ("query",
             "DNS Lookup: example.com"),
            ("reverse",
             "Reverse Lookup: 203.0.113.11"),
            ("trace",
             "DNS Trace: www.shop.test"),
            ("whois",
             "WHOIS: https://example.com/about"),
            ("batch",
             "Batch Lookup: 2 domains"),
        ],
    )
    def test_heading(
        self,
        run: Run,
        domain_file: DomainFile,
        command: str,
        heading: str
    ) -> None:
        """
        Whoever scrolls back finds out what a table is about
        """
        targets = TARGETS | {"batch": domain_file("example.com", "v6.example")}
        result = run(command, targets[command])
        assert result.stdout.splitlines()[1].endswith(f" {heading}")

    def test_query_table(self, run: Run, network: FakeNetwork) -> None:
        """
        A mail server comes with its priority, and the last line names the server that was asked
        """
        network.servers["192.0.2.99"] = answers(RECORDS)
        result = run("query", "example.com", "--type", "MX", "--server", "192.0.2.99")
        assert table_cells(result.stdout) == [
            ["Type",
             "Value",
             "TTL"],
            ["MX",
             "mx1.example.com (priority: 10)",
             "5m"],
            ["MX",
             "mx2.example.com (priority: 20)",
             "5m"],
        ]
        assert "Nameserver: 192.0.2.99" in result.stdout

    def test_reverse_table(self, run: Run) -> None:
        """
        A hostname stands beside the address that leads to it
        """
        result = run("reverse", "203.0.113.12")
        assert table_cells(result.stdout) == [
            ["IP Address",
             "Hostname",
             "TTL"],
            ["203.0.113.12",
             "ho[/]st.example",
             "5m"],
        ]
        assert "Found 1 record(s)" in result.stdout

    @pytest.mark.parametrize(
        ("ttl",
         "shown"),
        [
            (59,
             "59s"),
            (60,
             "1m"),
            (300,
             "5m"),
            (3599,
             "59m"),
            (3600,
             "1h"),
            (86399,
             "23h"),
            (86400,
             "1d"),
            (172800,
             "2d"),
        ],
    )
    def test_ttl(self, run: Run, network: FakeNetwork, ttl: int, shown: str) -> None:
        """
        The largest unit that fits is enough to judge how long a record is kept
        """
        network.servers[SYSTEM_RESOLVER] = answers(f"v4.example. {ttl} IN A 192.0.2.80")
        result = run("query", "v4.example", "--type", "A")
        assert table_cells(result.stdout)[1] == ["A", "192.0.2.80", shown]

    @pytest.mark.parametrize(
        ("milliseconds",
         "shown"),
        [
            (0.4,
             "0ms"),
            (999.4,
             "999ms"),
            (999.6,
             "1.0s"),
            (10002,
             "10.0s"),
            (120001,
             "120.0s"),
        ],
    )
    def test_time(
        self,
        capsys: pytest.CaptureFixture[str],
        milliseconds: float,
        shown: str
    ) -> None:
        """
        A lookup that waited for a dead server takes no more room than any other
        """
        record = DNSRecord(RecordType.A, "192.0.2.80", 300)
        result = DNSResult("v4.example", [record], query_time_ms = milliseconds)
        print_summary(result)
        assert f"Found 1 record(s) in {shown}\n" in capsys.readouterr().out

        print_batch_results([result], [RecordType.A], elapsed_ms = milliseconds)
        batch = capsys.readouterr().out
        assert table_cells(batch)[1][-1] == shown
        assert f"1 domains, 1 total records in {shown}\n" in batch

    @pytest.mark.parametrize(("servers", "rest"), [(4, []), (5, ["... and 1 more"])])
    def test_name_servers_of_a_domain(
        self,
        run: Run,
        whois_replies: Replies,
        servers: int,
        rest: list[str]
    ) -> None:
        """
        A long list is cut short in the table, which says so, and complete in the JSON
        """
        names = [f"ns{i + 1}.example.net" for i in range(servers)]
        lines = [f"Name Server: {name}" for name in names]
        whois_replies["example.com"] = "\n".join(["Domain Name: EXAMPLE.COM", *lines])
        rows = table_cells(run("whois", "example.com").stdout)
        shown = [value for label, value in rows if label in ("Name Servers", "")]
        assert shown == [*names[: 4], *rest]

        data = json.loads(run("whois", "example.com", "--json").stdout)
        assert data["name_servers"] == names

    @pytest.mark.parametrize(
        ("dates",
         "in_table",
         "in_json"),
        [
            ([],
             "-",
             None),
            (["20240105"],
             "20240105",
             "20240105"),
            (
                ["1995-08-14T04:00:00Z",
                 "2011-12-13T14:15:16Z"],
                "1995-08-14",
                "1995-08-14T04:00:00+00:00"
            ),
        ],
        ids = ["missing",
               "only digits",
               "several"],
    )
    def test_creation_date(
        self,
        run: Run,
        whois_replies: Replies,
        dates: list[str],
        in_table: str,
        in_json: str | None
    ) -> None:
        """
        A reply can have any number of dates, and python-whois leaves plain digits as they are
        """
        lines = [f"Creation Date: {date}" for date in dates]
        whois_replies["example.com"] = "\n".join(["Domain Name: EXAMPLE.COM", *lines])
        rows = table_cells(run("whois", "example.com").stdout)
        assert ["Created", in_table] in rows

        data = json.loads(run("whois", "example.com", "--json").stdout)
        assert data["creation_date"] == in_json


class TestLongValues:
    """
    Tests for values that are wider than their column
    """
    @pytest.mark.parametrize("width", [80, 120])
    def test_txt_record(self, run: Run, width: int) -> None:
        """
        A key without spaces is wrapped, so all of it can be read
        """
        result = run("query", "key.example", "--type", "TXT", width = width)
        assert table_column(result.stdout, 1) == f'"{LONG_KEY}"'

    def test_hostname(self, run: Run) -> None:
        """
        Neither the address nor the hostname is cut off when both are long
        """
        result = run("reverse", LONG_ADDRESS)
        assert table_column(result.stdout, 0) == LONG_ADDRESS
        assert table_column(result.stdout, 1) == LONG_NAME

    def test_trace_answer(self, run: Run, network: FakeNetwork) -> None:
        """
        The tree and the final line of a trace both hold the whole answer
        """
        network.servers[NS1] = replies(answer = f'shop.test. 300 IN TXT "{LONG_KEY}"')
        result = run("trace", "shop.test", "--type", "TXT")
        assert re.sub(r"[\s│]", "", result.stdout).count(LONG_KEY) == 2

    @pytest.mark.parametrize("command", ["batch", "whois"])
    def test_word_in_a_message(
        self,
        run: Run,
        domain_file: DomainFile,
        whois_replies: Replies,
        command: str
    ) -> None:
        """
        An error is shown at once, whatever a list or a server has put into it
        """
        whois_replies["missing.com"] = f'No match for "{LONG_WORD}".'
        target = domain_file(LONG_WORD) if command == "batch" else "missing.com"
        start = time.process_time()
        result = run(command, target)
        assert time.process_time() - start < 5
        assert result.exit_code == 1
        assert LONG_WORD in result.stdout.replace("\n", "")

    def test_whois_field(self, run: Run, whois_replies: dict[str, str]) -> None:
        """
        A registrant without spaces in its name is wrapped too
        """
        whois_replies["example.com"] = WHOIS.replace("Acme", LONG_KEY)
        result = run("whois", "example.com")
        assert LONG_KEY in "".join(row[1] for row in table_cells(result.stdout))


@pytest.mark.skipif(not shutil.which("just"), reason = "the recipes need just on PATH")
@pytest.mark.skipif(os.name == "nt", reason = "uses a shell script for uv")
class TestRecipes:
    """
    Tests for the shortcuts in the justfile
    """
    @pytest.fixture
    def handed_to_uv(self, tmp_path: Path) -> Just:
        """
        Runs a recipe with a stand-in for uv and returns the arguments that reach it
        """
        uv = tmp_path / "uv"
        uv.write_text('#!/bin/sh\nprintf "%s\\0" "$@"\n')
        uv.chmod(0o755)
        path = f"{tmp_path}{os.pathsep}{os.environ['PATH']}"

        def just(*arguments: str) -> list[str]:
            """
            Run just with these arguments and return those that it hands to uv
            """
            result = subprocess.run(
                ["just",
                 *arguments],
                cwd = PROJECT_ROOT,
                env = os.environ | {"PATH": path},
                capture_output = True,
                text = True,
                check = True,
            )
            return result.stdout.split("\0")[:-1]

        return just

    @pytest.mark.parametrize("recipe", ["lookup", "reverse", "trace", "batch", "whois"])
    def test_shortcut_runs_a_working_command(
        self,
        run: Run,
        domain_file: DomainFile,
        handed_to_uv: Just,
        recipe: str
    ) -> None:
        """
        The command line behind a recipe is one that the application accepts
        """
        target = {
            "lookup": "example.com",
            "reverse": "203.0.113.11",
            "trace": "www.shop.test",
            "batch": domain_file("example.com"),
            "whois": "example.com",
        }[recipe]
        command = handed_to_uv(recipe, target)
        assert command[: 2] == ["run", "dnslookup"]
        assert run(*command[2 :]).exit_code == 0

    @pytest.mark.parametrize(
        "recipe",
        ["run",
         "lookup",
         "reverse",
         "trace",
         "batch",
         "whois"]
    )
    def test_shell_does_not_read_what_was_typed(
        self,
        handed_to_uv: Just,
        recipe: str
    ) -> None:
        """
        A pasted name reaches the application whole, whatever characters are in it
        """
        name = "it's $HOME; echo ran\necho ran too #"
        assert handed_to_uv(recipe, name)[-1] == name

    @pytest.mark.parametrize("recipe", ["lookup", "batch", "ruff", "mypy", "test"])
    def test_options_stay_whole(self, handed_to_uv: Just, recipe: str) -> None:
        """
        An option value with a space in it is still one argument
        """
        options = ["-k", "one or two"]
        assert handed_to_uv(recipe, "example.com", *options)[-2 :] == options


class TestTraceView:
    """
    Tests for the tree that the trace command prints
    """
    def test_every_zone_is_labeled(self, run: Run, network: FakeNetwork) -> None:
        """
        Each level shows its zone name and only the last one is called authoritative
        """
        network.servers[REGISTRY] = delegates({"co.test.": {"ns.co.test.": NS1}})
        network.servers[NS1] = delegates({"shop.co.test.": {"ns.shop.co.test.": NS2}})
        network.servers[NS2] = replies(
            answer = "www.shop.co.test. 300 IN A 203.0.113.50"
        )
        result = run("trace", "www.shop.co.test")
        assert zone_labels(result.stdout) == [
            "[.] Root",
            "[test.] TLD",
            "[co.test.] Zone",
            "[shop.co.test.] Authoritative",
        ]
        assert "Resolution complete: 203.0.113.50" in result.stdout

    @pytest.mark.parametrize(
        ("last_reply",
         "label"),
        [
            (replies(rcode = dns.rcode.NXDOMAIN),
             "Authoritative"),
            (
                replies(answer = "www.shop.test. 300 IN CNAME edge.cdn.test."),
                "Authoritative"
            ),
            (replies(rcode = dns.rcode.REFUSED),
             "Zone"),
            (replies(authority = f". {SOA_DATA}"),
             "Zone"),
            (
                replies(
                    answer = "www.shop.test. 300 IN A 198.51.100.66",
                    authoritative = False
                ),
                "Zone"
            ),
        ],
        ids = ["denial",
               "alias",
               "refusal",
               "lame",
               "intercepted answer"],
    )
    def test_zone_without_an_answer_is_not_called_authoritative(
        self,
        run: Run,
        network: FakeNetwork,
        last_reply: Server,
        label: str
    ) -> None:
        """
        It takes an answer from its own data, and "no such name" is one as well
        """
        network.servers[NS1] = network.servers[NS2] = last_reply
        result = run("trace", "www.shop.test")
        assert zone_labels(result.stdout)[2] == f"[shop.test.] {label}"

    def test_zone_is_authoritative_if_its_second_server_has_the_answer(
        self,
        run: Run,
        network: FakeNetwork
    ) -> None:
        """
        A dead server says nothing about its zone, so the last one that was asked decides
        """
        network.servers[NS2] = network.servers.pop(NS1)
        result = run("trace", "www.shop.test")
        assert zone_labels(result.stdout)[-1] == "[shop.test.] Authoritative"
        assert "Total hops: 4" in result.stdout

    def test_nameserver_without_an_address_is_shown(
        self,
        run: Run,
        network: FakeNetwork
    ) -> None:
        """
        A name that does not resolve is what to repair, so it is not left out
        """
        network.servers[REGISTRY] = delegates({"shop.test.": {"ns9.shop.test.": None}})
        result = run("trace", "www.shop.test")
        assert "ns9.shop.test (no address)" in result.stdout

    def test_failed_trace_still_shows_its_path(
        self,
        run: Run,
        network: FakeNetwork
    ) -> None:
        """
        The servers that were asked are listed above the error
        """
        del network.servers[NS1]
        network.servers[NS2] = replies(rcode = dns.rcode.REFUSED)
        result = run("trace", "www.shop.test")
        assert f"ns1.shop.test ({NS1})" in result.stdout
        assert "REFUSED" in result.stdout
        assert "No usable reply from any nameserver of zone 'shop.test'" in result.stdout
        assert "Resolution complete" not in result.stdout

    def test_alias_starts_a_new_branch(self, run: Run, network: FakeNetwork) -> None:
        """
        The second walk of a trace is not merged into the first one
        """
        network.servers[REGISTRY] = delegates(
            {
                "shop.test.": {
                    "ns1.shop.test.": NS1
                },
                "cdn.test.": {
                    "ns1.cdn.test.": NS2
                },
            }
        )
        network.servers[NS1] = answers("www.shop.test. 60 IN CNAME edge.cdn.test.")
        network.servers[NS2] = answers("edge.cdn.test. 60 IN A 203.0.113.99")
        result = run("trace", "www.shop.test")
        assert result.stdout.count("[.] Root") == 2
        assert result.stdout.index("CNAME: edge.cdn.test"
                                   ) < result.stdout.index("[cdn.test.]")

    def test_intercepted_answer_is_not_called_complete(
        self,
        run: Run,
        network: FakeNetwork
    ) -> None:
        """
        An answer without the authoritative bit comes with a warning
        """
        network.servers[ROOT] = replies(
            answer = "www.shop.test. 60 IN A 198.51.100.66",
            authoritative = False,
        )
        result = run("trace", "www.shop.test")
        assert result.exit_code == 0
        assert "Warning: Cached or intercepted answer: 198.51.100.66" in result.stdout
        assert "not authoritative" in result.stdout
        assert "Resolution complete" not in result.stdout


class TestUntrustedText:
    """
    Tests that text from DNS, WHOIS, and the command line is never read as markup
    """
    def test_query_table(self, run: Run) -> None:
        """
        Brackets and colons in a TXT record are shown as they are
        """
        result = run("query", "markup.example", "--type", "TXT", width = 200)
        assert result.exit_code == 0
        assert MARKUP in result.stdout

    def test_ipv6_address(self, run: Run) -> None:
        """
        A group of an IPv6 address is not replaced by an emoji
        """
        result = run("query", "v6.example", "--type", "AAAA")
        assert "2001:db8:1:b::10" in result.stdout

    def test_reverse_table(self, run: Run) -> None:
        """
        Brackets in a hostname are shown as they are
        """
        result = run("reverse", "203.0.113.12")
        assert result.exit_code == 0
        assert "ho[/]st.example" in result.stdout

    def test_reverse_heading(self, run: Run) -> None:
        """
        The address in the heading is shown as it was typed
        """
        assert "2001:db8:1:b::10" in run("reverse", "2001:db8:1:b::10").stdout

    def test_batch_table(self, run: Run, domain_file: DomainFile) -> None:
        """
        One strange name does not lose the rest of the table
        """
        path = domain_file("ho[/]st.example", "example.com", "missing[/].example")
        result = run("batch", path, "--type", "A", width = 200)
        assert [row[0] for row in table_cells(result.stdout)[1 :]] == [
            "ho[/]st.example",
            "example.com",
            "missing[/].example",
        ]
        assert "missing[/].example: The DNS query name does not exist" in result.stdout

    def test_trace_tree(self, run: Run, network: FakeNetwork) -> None:
        """
        Zone names, server names, and answers in a trace are shown as they are
        """
        network.servers[REGISTRY] = delegates(
            {"sh[/]op.test.": {
                "ns[/].sh[/]op.test.": NS2
            }}
        )
        network.servers[NS2] = replies(answer = f'sh[/]op.test. 60 IN TXT "{MARKUP}"')
        result = run("trace", "sh[/]op.test", "--type", "TXT", width = 200)
        assert result.exit_code == 0
        assert "[sh[/]op.test.] Authoritative" in result.stdout
        assert "ns[/].sh[/]op.test" in result.stdout
        assert f'Resolution complete: "{MARKUP}"' in result.stdout

    def test_whois_table(self, run: Run) -> None:
        """
        Brackets and colons in a WHOIS field are shown as they are
        """
        result = run("whois", "example.com", width = 200)
        assert result.exit_code == 0
        assert f"Acme {MARKUP} Ltd" in result.stdout

    def test_whois_error(self, run: Run, whois_replies: dict[str, str]) -> None:
        """
        The registry's own words are shown as they are when it finds nothing
        """
        whois_replies["missing.com"] = f'No match for "MISSING.COM". {MARKUP}'
        assert MARKUP in run("whois", "missing.com", width = 200).stdout

    @pytest.mark.parametrize("command", ["query", "reverse", "trace", "whois"])
    def test_spinner(self, run: Run, command: str) -> None:
        """
        The name in the progress message cannot stop the command from running
        """
        result = run(command, "no[/]pe", "--json", env = COLOR_TERMINAL)
        assert json.loads(result.stdout)["domain"] == "no[/]pe"

    @pytest.mark.parametrize("shared", [console, error_console])
    def test_message_beside_a_spinner(self, shared: PlainConsole) -> None:
        """
        A console shows any message as it is, and leaves one that has a style alone
        """
        styled = plain(MARKUP, "bold")
        assert str(shared.status(MARKUP).renderable.text) == MARKUP
        assert shared.status(styled).renderable.text is styled

    def test_command_line_messages(self, run: Run, tmp_path: Path) -> None:
        """
        A file name or record type in a message is shown as it was typed
        """
        missing = run("batch", str(tmp_path / "no[/]pe.txt"), width = 200)
        assert missing.exit_code == 1
        assert "no[/]pe.txt" in missing.stderr.replace("\n", "")
        assert "'[/]'" in run("query", "example.com", "--type", "A,[/]").stderr


class TestControlCharacters:
    """
    Tests that control characters in a name or value are shown and never sent to the terminal
    """
    def test_whois_table(self, run: Run, whois_replies: dict[str, str]) -> None:
        """
        Every field of a WHOIS reply can be written by whoever runs the server
        """
        whois_replies["hostile.com"] = HOSTILE_WHOIS
        result = run("whois", "hostile.com", width = 200)
        assert result.exit_code == 0
        assert not RAW_CONTROLS.search(result.stdout)
        for field in ("Registrar", "Status", "Registrant", "Country"):
            assert rf"{field} \x1b]0;owned\x07\x1b[2J" in result.stdout
        assert r"\x9b2J\u202eknaB" in result.stdout

    def test_whois_error(self, run: Run, whois_replies: dict[str, str]) -> None:
        """
        A reply that is shown as a whole keeps its lines and loses its commands
        """
        whois_replies["gone.com"] = f'No match for "GONE.COM".\r\nNote:\t{CONTROLS}\r\n'
        result = run("whois", "gone.com", width = 200)
        assert not RAW_CONTROLS.search(result.stdout)
        assert re.search(
            r'No match for "GONE.COM"\.\nNote: +\\x1b]0;owned',
            result.stdout
        )

    @pytest.mark.parametrize(
        ("server",
         "shown"),
        [(replies(),
          3),
         (answers(""),
          2)],
        ids = ["no record",
               "no such name"],
    )
    def test_query(
        self,
        run: Run,
        network: FakeNetwork,
        server: Server,
        shown: int
    ) -> None:
        """
        The heading, the panel, and the last line repeat what was typed
        """
        address = f"fe80::1%{CONTROLS}"
        network.servers[address] = server
        name = f"x{ASCII_CONTROLS}.example"
        result = run("query", name, "--type", "A", "--server", address, width = 200)
        assert not RAW_CONTROLS.search(result.stdout)
        assert result.stdout.count(r"\x1b]0;owned") == shown

    def test_record_values(self, capsys: pytest.CaptureFixture[str]) -> None:
        """
        No table relies on dnspython to escape what a server sent
        """
        result = DNSResult(
            domain = "example.com",
            records = [DNSRecord(RecordType.A,
                                 CONTROLS,
                                 300)]
        )
        print_results_table(result)
        print_batch_results([result], [RecordType.A], elapsed_ms = 0)
        shown = capsys.readouterr().out
        assert not RAW_CONTROLS.search(shown)
        assert shown.count(r"\x1b]0;owned") == 2

    def test_batch_table(self, run: Run, domain_file: DomainFile) -> None:
        """
        A line of a domain list from somewhere else cannot rewrite the table
        """
        path = domain_file(f"x{CONTROLS}.example", "example.com")
        result = run("batch", path, "--type", "A", width = 200)
        assert not RAW_CONTROLS.search(result.stdout)
        assert table_cells(result.stdout)[1][0].startswith(r"x\x1b]0;owned")

    @pytest.mark.parametrize(
        ("error",
         "authoritative"),
        [(None,
          True),
         (None,
          False),
         (CONTROLS,
          False)],
        ids = ["complete",
               "intercepted",
               "failed"],
    )
    def test_trace_tree(
        self,
        capsys: pytest.CaptureFixture[str],
        error: str | None,
        authoritative: bool
    ) -> None:
        """
        The heading, each part of a hop, and the last line are shown as text
        """
        hop = TraceHop(
            zone = CONTROLS,
            server = CONTROLS,
            server_ip = CONTROLS,
            response = CONTROLS,
            is_authoritative = authoritative,
        )
        print_trace_result(
            TraceResult(
                domain = CONTROLS,
                hops = [hop],
                final_answer = CONTROLS,
                error = error
            )
        )
        shown = capsys.readouterr().out
        assert not RAW_CONTROLS.search(shown)
        assert re.sub(r"[\s│]", "", shown).count(r"\x1b]0;owned") == 6

    @pytest.mark.parametrize("command", ["query", "reverse", "trace", "whois"])
    def test_spinner(self, command: str) -> None:
        """
        The progress message holds the typed name as text, even one that is never sent
        """
        result = subprocess.run(
            [sys.executable,
             "-m",
             "dnslookup",
             command,
             f"no..name{ASCII_CONTROLS}"],
            env = os.environ | COLOR_TERMINAL | {"COLUMNS": "200"},
            capture_output = True,
            text = True,
        )
        assert result.returncode == 1
        assert r" no..name\x1b]0;owned" in result.stderr
        assert "\x1b]0;" not in result.stderr
        assert "\x1b[2J" not in result.stderr

    @pytest.mark.parametrize("option", ["--type", "--server"])
    def test_rejected_option(self, run: Run, option: str) -> None:
        """
        An option value is quoted back as text in the error message
        """
        result = run("query", "example.com", option, CONTROLS, width = 200)
        assert result.exit_code == 2
        assert not RAW_CONTROLS.search(result.stderr)
        assert r"\x1b]0;owned" in result.stderr
