"""
ⒸAngelaMos | 2026
test_whois_reader.py

Tests for reading a WHOIS reply in a process of its own

What comes back from the process has to be what python-whois makes of the same
text. So the tests ask the library directly as well, and compare the two. No test
measures time: a slow reply takes far longer than each limit on any machine.

Tests:
  TestFields - values and errors arrive as the library has them
  TestLimit - a slow reply is given up, and its process never outlives the tool for long
  TestStart - the process runs this tool with its library, and no file of the current folder

Connects to:
  whois_reader.py - read_in_time() exercised here, and the process that it starts
  whois_lookup.py - lookup_whois() shows whose fault a failed start is
  fake_network.py - imports SLOW_REPLY and WHOIS_REGISTRY
"""

import json
import os
import shutil
import signal
import subprocess
import sys
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
import whois
from whois import WhoisEntry
from whois.exceptions import WhoisDomainNotFoundError, WhoisError

from dnslookup import whois_reader
from dnslookup.whois_lookup import lookup_whois
from dnslookup.whois_reader import read_in_time
from tests.fake_network import SLOW_REPLY, WHOIS_REGISTRY, Replies


TIME_TO_INTERRUPT = 1.0

COMPANY_COM = """Domain Name: COMPANY.COM
Domain Name: company.com.
Registrar: Example Registrar, Inc.
Updated Date: 2026-01-01T10:00:00+0900
Creation Date: 2020-01-01T00:00:00Z
Creation Date: 2020-01-02T00:00:00.25-03:30
Registry Expiry Date: 20300101
Domain Status: clientHold
Domain Status: clientTransferProhibited
Name Server: NS1.EXAMPLE.NET
Registrant Organization: M\N{LATIN SMALL LETTER U WITH DIAERESIS}ller \N{HOT BEVERAGE} \\u0041 "Ltd"
"""
MISSING_COM = 'No match for "MISSING.COM".\r\nTerms of use: \N{HOT BEVERAGE}\r\n'
UNDATED_COM = "Domain Name: COMPANY.COM\nCreation Date: 0000-00-00\n"
COMPANY_JP = """[Domain Name]                   COMPANY.JP
[Created on]                    2001/01/01
[Last Updated]                  2026/01/01 01:05:02 (JST)
"""
COMPANY_ML = """Domain name:
   COMPANY.ML

Domain Nameservers:
NS1.EXAMPLE.NET
NS2.EXAMPLE.NET

Domain Nameservers:
NS3.EXAMPLE.NET
"""
COMPANY_GA = (
    "Nom de domaine: company.ga\r\n"
    "[HOLDER]\r\n"
    "ID Contact: 1\r\n"
    "Type: ORGANISATION\r\n"
    "Nom: Example Company\r\n"
)
COMPANY_SG = """Domain Name: company.sg
Technical Contact:
    Name
Name Servers:
"""

TOOL = Path(whois_reader.__file__).parents[1]
LIBRARIES = Path(whois.__file__).parents[1]
READ_IN_A_SHELL = f"""
import sys
sys.path = ["", *sys.path, {str(LIBRARIES)!r}]
from dnslookup.whois_reader import read_in_time
print(read_in_time("company.ml", {COMPANY_ML!r})["domain_name"])
"""


def written_out(fields: dict[str, Any]) -> str:
    """
    Write fields with the offset of each date, which is left out when two dates are compared
    """
    return json.dumps(fields, default = datetime.isoformat)


@pytest.fixture
def interrupt() -> Iterator[None]:
    """
    Raise what Ctrl+C raises, a moment after the test has begun
    """
    previous = signal.signal(signal.SIGALRM, signal.default_int_handler)
    signal.setitimer(signal.ITIMER_REAL, TIME_TO_INTERRUPT)
    yield
    signal.setitimer(signal.ITIMER_REAL, 0)
    signal.signal(signal.SIGALRM, previous)


class TestFields:
    """
    Tests that a reply means the same in another process
    """
    @pytest.mark.parametrize(
        ("domain",
         "text"),
        [
            ("company.com",
             COMPANY_COM),
            ("company.jp",
             COMPANY_JP),
            ("company.ml",
             COMPANY_ML),
            ("company.ga",
             COMPANY_GA),
            ("company.com",
             "The queried object does not exist"),
        ],
        ids = [
            "several values, offsets, and a date in digits",
            "date with a named time zone",
            "lists in a list",
            "Windows line ends",
            "no value at all",
        ],
    )
    def test_fields_are_those_of_the_library(self, domain: str, text: str) -> None:
        """
        No value is lost, renamed, or turned into one of another type on the way
        """
        expected = WhoisEntry.load(domain, text)
        fields = read_in_time(domain, text)
        assert fields == expected
        assert written_out(fields) == written_out(expected)

    @pytest.mark.parametrize(
        ("domain",
         "text",
         "is_missing"),
        [
            ("missing.com",
             MISSING_COM,
             True),
            ("company.com",
             UNDATED_COM,
             False),
            (
                "company.com",
                UNDATED_COM.replace("0000-00-00",
                                    "2020-01-01T00:00:00+99:00"),
                False
            ),
            ("company.sg",
             COMPANY_SG,
             False),
        ],
        ids = [
            "missing domain",
            "date that is none",
            "date with an offset that is none",
            "line in another form",
        ],
    )
    def test_error_is_that_of_the_library(
        self,
        domain: str,
        text: str,
        is_missing: bool
    ) -> None:
        """
        The text is the same, and a missing domain can be told from a reply that is no use
        """
        with pytest.raises(Exception) as expected:
            WhoisEntry.load(domain, text)
        with pytest.raises(WhoisError) as error:
            read_in_time(domain, text)

        assert str(error.value) == str(expected.value)
        assert isinstance(error.value, WhoisDomainNotFoundError) == is_missing


class TestLimit:
    """
    Tests for a reply that takes longer to read than anybody waits
    """
    def test_slow_reply_is_given_up(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """
        A search that has begun is ended from outside
        """
        monkeypatch.setattr(whois_reader, "READING_TIME", 0.5)
        with pytest.raises(TimeoutError, match = "takes too long to read"):
            read_in_time("company.eu", SLOW_REPLY)

    def test_process_that_nobody_stops_ends_by_itself(self) -> None:
        """
        The tool can be killed while it waits, and then there is no other limit
        """
        reader = subprocess.run(
            [sys.executable,
             "-c",
             whois_reader.PROGRAM],
            input = json.dumps([sys.path,
                                0.25,
                                "company.eu",
                                SLOW_REPLY]).encode(),
            capture_output = True,
        )
        assert reader.stdout == b""
        assert reader.stderr.startswith(b"Timeout")

    @pytest.mark.usefixtures("interrupt")
    def test_interrupt_leaves_no_process_behind(self) -> None:
        """
        Ctrl+C ends the reading as it ends everything else
        """
        with pytest.raises(KeyboardInterrupt):
            read_in_time("company.eu", SLOW_REPLY)

        _, status = os.waitpid(-1, 0)
        assert os.waitstatus_to_exitcode(status) == -signal.SIGKILL

    def test_replies_are_read_side_by_side(self) -> None:
        """
        A program can look up many domains in threads, and each gets its own answer
        """
        names = [f"company-{i}.com" for i in range(8)]
        texts = [f"Domain Name: {name}\n" for name in names]
        with ThreadPoolExecutor(max_workers = 4) as threads:
            entries = threads.map(read_in_time, names, texts)
            assert [entry["domain_name"] for entry in entries] == names


class TestStart:
    """
    Tests for what the process depends on
    """
    def test_library_is_found_where_the_tool_has_it(
        self,
        monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """
        The tool can run from a folder with its libraries, by a Python that has none installed
        """
        monkeypatch.setattr(sys, "executable", sys._base_executable)
        assert read_in_time("company.ml", COMPANY_ML)["domain_name"] == "COMPANY.ML"

    @pytest.mark.parametrize("name", ["dns-lookup", f"dns{os.pathsep} lookup"])
    def test_tool_is_found_in_its_source_folder(
        self,
        tmp_path: Path,
        name: str
    ) -> None:
        """
        A Python shell needs no installation there, whatever the folder is called
        """
        folder = tmp_path / name
        shutil.copytree(TOOL / "dnslookup", folder / "dnslookup")
        shell = subprocess.run(
            [sys._base_executable,
             "-c",
             READ_IN_A_SHELL],
            cwd = folder,
            env = os.environ | {"PYTHONPATH": ""},
            capture_output = True,
            text = True,
        )
        assert shell.stdout == "COMPANY.ML\n", shell.stderr

    def test_other_version_of_the_tool_is_not_run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path
    ) -> None:
        """
        The tool can be installed and also be used from a shell in its source folder
        """
        (tmp_path / "dnslookup").mkdir()
        (tmp_path / "dnslookup" / "__init__.py").touch()
        others = [folder for folder in sys.path if folder != str(TOOL)]
        monkeypatch.setattr(sys, "path", ["", str(tmp_path), *others])
        assert read_in_time("company.ml", COMPANY_ML)["domain_name"] == "COMPANY.ML"

    @pytest.mark.parametrize("entry", ["", Path()], ids = ["empty", "no text"])
    @pytest.mark.parametrize("name", ["json", "whois", "dnslookup"])
    def test_file_in_the_current_folder_is_not_run(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        name: str,
        entry: str | Path
    ) -> None:
        """
        A folder with downloads can hold a file that is named like a module
        """
        (tmp_path / f"{name}.py").write_text("raise SystemExit(1)\n")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("PYTHONPATH", os.pathsep)
        monkeypatch.setattr(sys, "path", [entry, *sys.path])
        assert read_in_time("company.ml", COMPANY_ML)["domain_name"] == "COMPANY.ML"

    @pytest.mark.parametrize(
        "settings",
        [{
            "LC_ALL": "C",
            "PYTHONUTF8": "0"
        },
         {
             "PYTHONIOENCODING": "utf-16"
         }],
        ids = ["ASCII only",
               "UTF-16"],
    )
    def test_letters_do_not_depend_on_the_system(
        self,
        monkeypatch: pytest.MonkeyPatch,
        settings: dict[str,
                       str]
    ) -> None:
        """
        A server in a data center often has no locale, and names are in any script
        """
        for variable, value in settings.items():
            monkeypatch.setenv(variable, value)

        fields = read_in_time("company.com", COMPANY_COM)
        assert fields == WhoisEntry.load("company.com", COMPANY_COM)

    @pytest.mark.parametrize(
        ("executable",
         "reason"),
        [
            ("/missing/python",
             "No such file or directory"),
            (shutil.which("false"),
             "returned non-zero exit status 1"),
        ],
        ids = ["not there",
               "ends at once"],
    )
    def test_failed_start_is_not_blamed_on_the_server(
        self,
        monkeypatch: pytest.MonkeyPatch,
        whois_replies: Replies,
        executable: str,
        reason: str
    ) -> None:
        """
        The server has answered, so the error is about this machine
        """
        monkeypatch.setattr(sys, "executable", executable)
        whois_replies["company.com"] = COMPANY_COM
        error = lookup_whois("company.com").error
        assert error
        assert error.startswith("The reply could not be read: ")
        assert reason in error
        assert WHOIS_REGISTRY not in error

    def test_missing_library_is_named(
        self,
        monkeypatch: pytest.MonkeyPatch,
        whois_replies: Replies
    ) -> None:
        """
        Python says at the end of its output what is missing, in color if the system asks for that
        """
        others = [folder for folder in sys.path if not Path(folder, "whois").exists()]
        monkeypatch.setattr(sys, "path", others)
        monkeypatch.setenv("FORCE_COLOR", "1")
        whois_replies["company.com"] = COMPANY_COM
        error = lookup_whois("company.com").error
        assert error
        assert error.startswith(
            "The reply could not be read: ModuleNotFoundError: No module named 'whois'"
        )
