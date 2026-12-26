"""
©AngelaMos | 2026
test_http_headers_scanner.py

Tests for http_headers_scanner — covers the shipped rules, the score
and grade math, mocked scans, and the command line itself

────────────────────────────────────────────────────────────────────
What "tests" are and why we write them
────────────────────────────────────────────────────────────────────
A test is a tiny Python function that calls our real code with a
known input and then ASSERTS that the result is what we expected.
If the assertion fails, pytest prints a red FAIL message — which
means we changed something and broke a behavior we cared about

Tests are insurance. The first time you write the code, the test
just confirms it works. But six months later when you refactor or
add a new feature, the existing tests catch any accidental breakage

────────────────────────────────────────────────────────────────────
Why we mock the network with respx
────────────────────────────────────────────────────────────────────
A test that hits a real website is FRAGILE. The site might be down,
slow, redesigned, or behind a captcha. None of that has anything to
do with whether OUR code is correct

`respx` is a library that intercepts httpx calls and returns a
canned response we control. So when we test scan("https://test"),
respx hands back EXACTLY the headers we tell it to — letting us
verify the scanning logic without touching the network

────────────────────────────────────────────────────────────────────
Coverage strategy
────────────────────────────────────────────────────────────────────
We test what a user of the scanner can see

  - evaluate_header: which values each shipped rule accepts
  - ScanReport.score: full points, half points, and rounding
  - scan(): redirects, and never downloading the page itself
  - main(): every grade and its exit code, failed scans, bad options,
    and strange text sent by a server
  - uv.lock: installing the project never takes git

Several of these tests run once per row of a list, so covering one
more case takes one more line
"""

# Standard library: file-like objects that live in memory. One of them
# stands in for a terminal that only knows plain English letters.
import io
# Standard library: clocks. We use one as a stopwatch.
import time
# Standard library: reads TOML, the file format of uv.lock.
import tomllib
# Standard library: the type hint for "something you can loop over once."
from collections.abc import Iterator
# Standard library: file paths as objects.
from pathlib import Path

# Third-party (httpx): we need its `Response` type to construct fake
# responses inside our mocked routes.
import httpx
# Third-party: the test runner. We also use its `@pytest.mark.parametrize`
# decorator to expand one test function into many test cases.
import pytest
# Third-party (respx): intercepts httpx calls and returns fakes we
# define, so tests do not actually hit the real internet.
import respx

# Local: our own module. We pull in the public pieces under test —
# the rules table, dataclasses, and the three entry functions.
from http_headers_scanner import (
    RULES,
    HeaderFinding,
    HeaderRule,
    ScanReport,
    Status,
    evaluate_header,
    main,
    scan,
)

# The address that most of our fake responses answer to
URL = "https://site.example.com/"

# A response that passes every rule. Tests send all of it, or leave out
# the headers they care about
GOOD_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
}


def _shipped_rule(header: str) -> HeaderRule:
    """
    Fetch the rule the scanner really uses, by header name
    """
    # A test with its own copy of a rule proves nothing about the
    # scanner: the copy keeps passing when the real rule breaks.
    # Searching by name means the order of RULES does not matter
    return next(rule for rule in RULES if rule.header == header)


# =============================================================================
# Fixtures — small helpers used by multiple tests
# =============================================================================
# A pytest "fixture" is a setup function pytest runs before a test
# that needs it. Tests ask for fixtures by listing them as parameters


@pytest.fixture
def hsts_rule() -> HeaderRule:
    """
    The real HSTS rule, which requires a max-age above zero
    """
    return _shipped_rule("Strict-Transport-Security")


@pytest.fixture
def framing_rule() -> HeaderRule:
    """
    The real X-Frame-Options rule, which also understands the CSP
    """
    return _shipped_rule("X-Frame-Options")


# =============================================================================
# evaluate_header — the pure function at the heart of the scanner
# =============================================================================
# These tests do not touch the network at all — we hand-build the
# headers dict and check the finding


def test_evaluate_header_present_with_a_good_value(hsts_rule: HeaderRule) -> None:
    """
    Header is present AND the value matches must_match → status = ok
    """
    headers = {"Strict-Transport-Security": "max-age=31536000"}
    finding = evaluate_header(hsts_rule, headers)
    assert finding.status == "ok"
    assert finding.actual_value == "max-age=31536000"


def test_evaluate_header_missing(hsts_rule: HeaderRule) -> None:
    """
    Header is not in the response at all → status = missing
    """
    # Empty dict — no headers at all
    headers: dict[str, str] = {}
    finding = evaluate_header(hsts_rule, headers)
    assert finding.status == "missing"
    # And actual_value should be None when the header was absent
    assert finding.actual_value is None


def test_evaluate_header_case_insensitive_lookup(hsts_rule: HeaderRule) -> None:
    """
    HTTP header names are case-insensitive per RFC 9110 — `Referrer-Policy`
    and `referrer-policy` and `REFERRER-POLICY` mean the same thing
    """
    # The server returned the header with lowercase letters, but the
    # rule asks for "Strict-Transport-Security" with the canonical case.
    # Without case-insensitive lookup, this test would fail
    headers = {"strict-transport-security": "max-age=31536000"}
    finding = evaluate_header(hsts_rule, headers)
    assert finding.status == "ok"


def test_evaluate_header_without_must_match_rejects_only_blank_values() -> None:
    """
    A header with nothing after the colon protects nobody
    """
    rule = HeaderRule(
        header = "X-Example",
        severity = "low",
        description = "Exists only in this test",
        recommendation = "Add: X-Example: anything",
    )
    assert evaluate_header(rule, {"X-Example": "anything"}).status == "ok"
    assert evaluate_header(rule, {"X-Example": "   "}).status == "weak"


def _grade_line(header_line: str) -> Status:
    """
    Grade one header, written the way a server sends it
    """
    name, value = header_line.split(": ", maxsplit = 1)
    return evaluate_header(_shipped_rule(name), {name: value}).status


# When a server sends a header twice, both values reach us with a comma
# between them. Browsers use the first HSTS header and the last
# Referrer-Policy. If two X-Frame-Options disagree, they block all framing


@pytest.mark.parametrize(
    "header_line",
    [
        "Strict-Transport-Security: max-age=31536000; includeSubDomains",
        "Strict-Transport-Security: includeSubDomains; max-age = 60",
        'Strict-Transport-Security: max-age="31536000"',
        "Strict-Transport-Security: max-age=031536000",
        "Strict-Transport-Security: unknown=1; max-age=60 ;preload;",
        "Strict-Transport-Security: max-age=60, max-age=0",
        "Strict-Transport-Security: max-age=60; preload, max-age=0",
        "Content-Security-Policy: default-src 'self'",
        "X-Content-Type-Options: NoSniff",
        "X-Content-Type-Options: nosniff, nosniff",
        "X-Frame-Options: DENY",
        "X-Frame-Options: SameOrigin",
        "X-Frame-Options: SAMEORIGIN, ALLOWALL",
        "Referrer-Policy: no-referrer",
        "Referrer-Policy: same-origin",
        "Referrer-Policy: strict-origin",
        "Referrer-Policy: strict-origin-when-cross-origin",
        "Referrer-Policy: unsafe-url, no-referrer",
        "Permissions-Policy: camera=*, geolocation=()",
        "Permissions-Policy: geolocation=self",
        'Permissions-Policy: geolocation="https://maps.example"',
        'Permissions-Policy: geolocation=(self "https://*.maps.example")',
        "Permissions-Policy: geolocation=(self https://maps.example)",
        "Permissions-Policy: camera=*, geolocation=();report-to=my-reports",
    ],
)
def test_values_that_protect_are_ok(header_line: str) -> None:
    """
    Every spelling that browsers accept has to pass
    """
    assert _grade_line(header_line) == "ok"


@pytest.mark.parametrize(
    "header_line",
    [
        "Strict-Transport-Security: max-age=0; includeSubDomains",
        "Strict-Transport-Security: includeSubDomains",
        "Strict-Transport-Security: max-age=60 includeSubDomains",
        "Strict-Transport-Security: max-age=60, includeSubDomains",
        "Strict-Transport-Security: max-age=60; includeSubDomains preload",
        "Strict-Transport-Security: max-age=60; includeSubDomains, preload",
        "Strict-Transport-Security: max-age=60;includeSubDomains,preload",
        "Strict-Transport-Security: includeSubDomains preload; max-age=60",
        "Strict-Transport-Security: includeSubDomains,preload;max-age=60",
        "Strict-Transport-Security: max-age=60; max-age=60",
        "Strict-Transport-Security: max-age=0, max-age=60",
        "Strict-Transport-Security: max-age=0, preload; max-age=60",
        "Content-Security-Policy: ",
        "X-Content-Type-Options: nosniff;",
        "X-Content-Type-Options: off, nosniff",
        "X-Frame-Options: SAMEORIGIN;",
        "X-Frame-Options: ALLOW-SAMEORIGIN",
        "X-Frame-Options: ALLOW-FROM https://partner.example",
        "Referrer-Policy: unsafe-url",
        "Referrer-Policy: no-referrer-when-downgrade",
        "Referrer-Policy: strict-same-origin",
        "Referrer-Policy: no-referrer, origin",
        "Permissions-Policy: camera=*, microphone=*",
        "Permissions-Policy: camera=(*), microphone=(self *)",
        "Permissions-Policy: camera=(); microphone=(); geolocation=()",
        "Permissions-Policy: camera=() microphone=() geolocation=()",
        "Permissions-Policy: camera=(), microphone=();",
        "Permissions-Policy: camera=(), microphone=(),",
        "Permissions-Policy: camera=('none')",
        "Permissions-Policy: camera='none', microphone=()",
        "Permissions-Policy: camera 'none'",
        'Permissions-Policy: "camera=(), microphone=()"',
    ],
)
def test_values_that_do_not_protect_are_weak(header_line: str) -> None:
    """
    A header can be there and still do nothing, so the value counts too
    """
    assert _grade_line(header_line) == "weak"


@pytest.mark.parametrize(
    "start",
    [
        "Strict-Transport-Security: max-age=1;",
        "Permissions-Policy: camera=(),",
    ],
)
def test_a_huge_header_does_not_keep_us_busy(start: str) -> None:
    """
    A server can send 90 KB of text that is made to slow a pattern down

    Every repetition looks like the setting we want, and the typo at the
    very end spoils them all. A careless pattern reads the whole rest of
    the text once per repetition. That takes half a minute, while ours
    need a few milliseconds
    """
    name, piece = start.split(": ")
    began = time.perf_counter()
    assert _grade_line(f"{name}: {piece * 9000} two words") == "weak"
    assert time.perf_counter() - began < 1


@pytest.mark.parametrize(
    "csp",
    [
        "default-src 'self'; frame-ancestors 'none'",
        "default-src 'self', Frame-Ancestors 'self'",
        "frame-ancestors https://partner.example",
    ],
)
def test_frame_ancestors_protects_without_the_old_header(
    framing_rule: HeaderRule,
    csp: str,
) -> None:
    """
    A CSP that says who may frame the page makes X-Frame-Options optional
    """
    headers = {"content-security-policy": csp}
    assert evaluate_header(framing_rule, headers).status == "ok"
    # ALLOWALL is a bad value, but browsers do not even look at it now
    headers["x-frame-options"] = "ALLOWALL"
    assert evaluate_header(framing_rule, headers).status == "ok"


@pytest.mark.parametrize("source", ["*", "'self' https:", "https://*"])
def test_frame_ancestors_that_allows_everyone_beats_deny(
    framing_rule: HeaderRule,
    source: str,
) -> None:
    """
    Browsers ignore DENY here, so the page is wide open
    """
    headers = {
        "Content-Security-Policy": f"frame-ancestors {source}",
        "X-Frame-Options": "DENY",
    }
    assert evaluate_header(framing_rule, headers).status == "weak"
    # This site already sends DENY, so advice that stops there is useless
    assert "frame-ancestors 'none'" in framing_rule.recommendation


# =============================================================================
# ScanReport.score and .grade — the math behind the report
# =============================================================================
# Score is computed from the findings on the fly, not stored. So we
# can build a synthetic ScanReport with whatever findings we want and
# assert exactly what the score should come out to


def _make_report(statuses: list[Status]) -> ScanReport:
    """
    Build a fake ScanReport pairing each rule with the given status

    Helper so each test does not have to construct findings by hand.
    The first item in `statuses` pairs with the first rule, etc.
    Pad the list with "missing" if it is shorter than RULES.

    The parameter is typed as `list[Status]` so mypy enforces the
    Literal contract at every call site — no runtime check or
    type-ignore escape hatch needed
    """
    findings: list[HeaderFinding] = []
    for index, rule in enumerate(RULES):
        # When the caller passed fewer statuses than rules, treat the
        # rest as missing. Common when a test only cares about the
        # first few rules
        status: Status = (statuses[index] if index < len(statuses) else "missing")
        findings.append(
            HeaderFinding(
                rule = rule,
                status = status,
                actual_value = None,
                note = "synthetic",
            )
        )
    return ScanReport(
        url = "https://example.com",
        final_url = "https://example.com",
        status_code = 200,
        findings = findings,
    )


def test_score_all_ok_is_100() -> None:
    """
    Every rule passing should yield a perfect score
    """
    statuses: list[Status] = ["ok"] * len(RULES)
    report = _make_report(statuses)
    assert report.score == 100
    # And the grade follows the score
    assert report.grade == "A"


def test_score_all_missing_is_zero() -> None:
    """
    Nothing present, nothing earned. Score = 0, grade = F
    """
    statuses: list[Status] = ["missing"] * len(RULES)
    report = _make_report(statuses)
    assert report.score == 0
    assert report.grade == "F"


def test_half_points_round_up() -> None:
    """
    A weak header earns half its points, and a .5 always rounds up

    The first site has 82.5 points. Python's own round() goes to the
    nearest EVEN number, so it would turn that into 82. The other sites
    have 87.5, 77.5, 67.5 and 57.5 points, the closest you can get to a
    better grade without reaching it
    """
    report = _make_report(["ok", "ok", "ok", "weak"])
    assert (report.score, report.grade) == (83, "B")
    report = _make_report(["ok", "ok", "ok", "weak", "ok"])
    assert (report.score, report.grade) == (88, "B")
    report = _make_report(["ok", "ok", "weak", "missing", "ok", "ok"])
    assert (report.score, report.grade) == (78, "C")
    report = _make_report(["ok", "missing", "ok", "ok", "weak", "ok"])
    assert (report.score, report.grade) == (68, "D")
    report = _make_report(["ok", "missing", "weak", "ok", "ok"])
    assert (report.score, report.grade) == (58, "F")


def test_score_does_not_change_when_a_rule_is_added_later(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    A report is graded by the rules it was scanned with
    """
    report = _make_report(["ok"] * len(RULES))
    # monkeypatch is a built-in fixture. It swaps something for the
    # length of one test and puts the original back afterwards
    monkeypatch.setattr("http_headers_scanner.RULES", [*RULES, RULES[0]])
    assert report.score == 100


# =============================================================================
# scan() — full pipeline against a mocked response
# =============================================================================
# `@respx.mock` intercepts every httpx request inside the test and
# returns whatever we set up in the body. The real network is never
# touched


@respx.mock
def test_scan_mocks_a_clean_response_and_grades_it_correctly() -> None:
    """
    A response with every recommended header set should score 100
    """
    # We respond to GET https://site.example.com/ with a 200 and the
    # full set of security headers. respx.get(...).mock(return_value=...)
    # registers the mock; the next request inside this test fires it
    respx.get(URL).mock(return_value = httpx.Response(200, headers = GOOD_HEADERS))

    report = scan(URL)

    assert report.status_code == 200
    assert report.score == 100
    assert report.grade == "A"
    # Every finding should be `ok`
    assert all(f.status == "ok" for f in report.findings)


@respx.mock
def test_scan_records_final_url_after_redirect() -> None:
    """
    When http://x.example.com/ → https://x.example.com/, the report
    must remember the final URL — that is what the user actually
    landed on
    """
    # First request: 301 to the https version
    respx.get("http://redirect.example.com/").mock(
        return_value = httpx.Response(
            status_code = 301,
            headers = {"Location": "https://redirect.example.com/"},
        )
    )
    # Final request: 200 with one header set
    respx.get("https://redirect.example.com/").mock(
        return_value = httpx.Response(
            status_code = 200,
            headers = {"X-Frame-Options": "DENY"},
        )
    )

    report = scan("http://redirect.example.com/")

    assert report.url == "http://redirect.example.com/"
    assert report.final_url == "https://redirect.example.com/"
    assert report.status_code == 200


@respx.mock
def test_scan_gives_up_on_endless_redirects() -> None:
    """
    A page that keeps redirecting to itself must not trap us in a loop
    """
    respx.get(URL).mock(return_value = httpx.Response(302, headers = {"Location": URL}))
    with pytest.raises(httpx.TooManyRedirects):
        scan(URL)


class _UnreadablePage(httpx.SyncByteStream):
    """
    A page that fails the test as soon as anyone downloads it
    """
    def __iter__(self) -> Iterator[bytes]:
        raise AssertionError("scan() must not download the page")


@respx.mock
@pytest.mark.parametrize("url", [URL, "http://moved.example.com/"])
def test_scan_never_downloads_a_page(url: str) -> None:
    """
    We only need headers, and a page can be huge or never end

    The second address redirects to the first, because a redirect can
    carry a page of its own
    """
    respx.get("http://moved.example.com/").mock(
        return_value = httpx.Response(
            status_code = 301,
            headers = {"Location": URL},
            stream = _UnreadablePage(),
        )
    )
    respx.get(URL).mock(
        return_value = httpx.Response(
            status_code = 200,
            headers = GOOD_HEADERS,
            stream = _UnreadablePage(),
        )
    )
    assert scan(url).grade == "A"


# =============================================================================
# main() — what the user sees, and the exit code scripts rely on
# =============================================================================
# `capsys` is a built-in fixture that captures everything printed during
# a test. `.out` is the normal output and `.err` is the error channel


def _run_cli(monkeypatch: pytest.MonkeyPatch, *words: str) -> int:
    """
    Run main() as if the user typed `headers` followed by these words
    """
    monkeypatch.setattr("sys.argv", ["headers", *words])
    # A wide screen, so rich does not wrap the text we look for, and no
    # terminal, so it leaves out the invisible codes that make colors
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.setenv("TTY_COMPATIBLE", "0")
    return main()


@respx.mock
@pytest.mark.parametrize(
    "row",
    [
        # score, grade, exit code, and the headers the site left out
        "90 A 0 Referrer-Policy Permissions-Policy",
        "80 B 0 X-Content-Type-Options Permissions-Policy",
        "70 C 1 Strict-Transport-Security",
        "60 D 1 Content-Security-Policy Referrer-Policy Permissions-Policy",
        "55 F 2 Content-Security-Policy X-Frame-Options",
    ],
)
def test_every_grade_has_its_report_and_exit_code(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    row: str,
) -> None:
    """
    90, 80, 70 and 60 are the lowest scores that still earn their grade
    """
    # The `*` collects whatever is left after the first three words
    score, grade, exit_code, *left_out = row.split()
    headers = {k: v for k, v in GOOD_HEADERS.items() if k not in left_out}
    respx.get(URL).mock(return_value = httpx.Response(200, headers = headers))

    assert _run_cli(monkeypatch, URL) == int(exit_code)

    printed = capsys.readouterr().out
    assert f"Grade: {grade}" in printed
    assert f"Score: {score} / 100" in printed
    for name in left_out:
        assert f"Header `{name}` is not set" in printed
        assert _shipped_rule(name).recommendation in printed


@respx.mock
def test_hsts_warning_appears_only_for_plain_http(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    Browsers ignore HSTS over plain HTTP, so the report has to say so
    """
    respx.route().mock(return_value = httpx.Response(200, headers = GOOD_HEADERS))
    _run_cli(monkeypatch, "http://site.example.com/")
    assert "Browsers IGNORE HSTS over HTTP" in capsys.readouterr().out
    _run_cli(monkeypatch, URL)
    assert "Browsers IGNORE HSTS over HTTP" not in capsys.readouterr().out


@respx.mock
def test_timeout_and_user_agent_are_sent_with_the_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    An option that is read but never used would look like it works
    """
    route = respx.get(URL).mock(return_value = httpx.Response(200))
    _run_cli(monkeypatch, URL, "--timeout", "2.5")
    request = route.calls.last.request
    assert request.extensions["timeout"]["read"] == 2.5
    assert request.headers["User-Agent"].startswith("http-headers-scanner/")


@respx.mock
@pytest.mark.parametrize("seconds", ["0", "-1", "nan", "inf", "1e10", "soon"])
def test_unusable_timeout_is_a_usage_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    seconds: str,
) -> None:
    """
    argparse reports a bad option by raising SystemExit with code 2
    """
    with pytest.raises(SystemExit) as stopped:
        _run_cli(monkeypatch, URL, f"--timeout={seconds}")
    assert stopped.value.code == 2
    assert "must be a number of seconds" in capsys.readouterr().err


# The next two tests need no mock, because these scans fail before
# anything is sent. They matter for the exit code: Python exits with 1
# after a crash, and for us 1 means grade C or D


@pytest.mark.parametrize(
    "url",
    [
        "example.com",
        "https://example.com:port",
        "https://example.com\r",
        "https://www..example.com",
    ],
)
def test_address_that_makes_no_sense_exits_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    url: str,
) -> None:
    """
    No scheme, a word as the port, a stray line ending, a doubled dot
    """
    assert _run_cli(monkeypatch, url) == 2
    assert "Request failed:" in capsys.readouterr().err


@pytest.mark.parametrize(
    "setting",
    [
        "ALL_PROXY=socks5://127.0.0.1:1",
        "ALL_PROXY=not-a-proxy://127.0.0.1:1",
        "SSL_CERT_FILE=/does/not/exist.pem",
    ],
)
def test_broken_network_setting_exits_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    setting: str,
) -> None:
    """
    httpx reads these from the environment, and each fails its own way
    """
    name, value = setting.split("=", maxsplit = 1)
    monkeypatch.setenv(name, value)
    assert _run_cli(monkeypatch, "http://127.0.0.1:1") == 2
    assert "Request failed:" in capsys.readouterr().err


@respx.mock
@pytest.mark.parametrize("reason", ["connection refused", "bad status line: [/x]"])
def test_failed_request_is_explained_on_stderr(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    reason: str,
) -> None:
    """
    Errors stay visible when the user saves the report to a file
    """
    respx.get(URL).mock(side_effect = httpx.ConnectError(reason))
    assert _run_cli(monkeypatch, URL) == 2
    printed = capsys.readouterr()
    assert f"Request failed: ConnectError: {reason}" in printed.err
    assert printed.out == ""


@respx.mock
def test_text_from_a_server_is_printed_harmlessly(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    A server can put anything it likes in a header
    """
    # `[/x]` looks like a color tag to rich. `\x1b[2J` clears a terminal,
    # so we want to see its code in the report instead of sending it
    headers = [(b"X-Frame-Options", b"[/x] \x1b[2J \x9b")]
    respx.get(URL).mock(return_value = httpx.Response(200, headers = headers))
    assert _run_cli(monkeypatch, URL) == 2
    assert r"(got `[/x] \x1b[2J \x9b`)" in capsys.readouterr().out


@respx.mock
def test_report_names_the_exact_url_it_scanned(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """
    Here `[brand]` is not a color tag and `:100:` is not an emoji

    The id at the end makes the URL wider than the screen, and it still
    has to stay in one piece
    """
    url = f"{URL}list?filter[brand]=acme&time=10:100:5&next=[/home]&id={'7' * 200}"
    respx.route().mock(return_value = httpx.Response(200, headers = GOOD_HEADERS))
    assert _run_cli(monkeypatch, url) == 0
    assert url in capsys.readouterr().out


@respx.mock
def test_output_works_on_a_terminal_without_unicode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """
    Python crashes when it prints a character the terminal cannot show
    """
    plain_terminal = io.TextIOWrapper(io.BytesIO(), encoding = "ascii")
    monkeypatch.setattr("sys.stdout", plain_terminal)
    headers = [(b"X-Frame-Options", "café".encode())]
    respx.get(URL).mock(return_value = httpx.Response(200, headers = headers))
    assert _run_cli(monkeypatch, URL) == 2
    with pytest.raises(SystemExit) as finished:
        _run_cli(monkeypatch, "--help")
    assert finished.value.code == 0


# =============================================================================
# uv.lock — the exact version of every dependency
# =============================================================================


def test_no_package_needs_git() -> None:
    """
    Many people download this project as a ZIP and do not have git

    uv needs git for a package that comes from a git repository. That is
    true for ANY package in uv.lock, even one that `just setup` skips,
    because uv looks at all of them when you add or update a package
    """
    lock_file = Path(__file__).with_name("uv.lock")
    packages = tomllib.loads(lock_file.read_text(encoding = "utf-8"))["package"]
    assert [p["name"] for p in packages if "git" in p["source"]] == []
