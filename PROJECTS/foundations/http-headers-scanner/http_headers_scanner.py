"""
©AngelaMos | 2026
http_headers_scanner.py

Scan a URL and grade its HTTP security headers A–F

When a browser asks a website for a page, the server sends back the
page itself PLUS a bunch of metadata called "HTTP response headers."
Some of those headers are security-critical: they tell the browser
"only talk to me over HTTPS," "do not let other sites embed me in
an iframe," "ignore guesses about file types," and more

If a website forgets these headers, real attacks become easier:
clickjacking, MIME-sniffing, mixed-content downgrades, XSS that
otherwise would have been stopped by a good Content-Security-Policy.
This script connects to a URL, pulls the headers, and tells you which
ones are missing or weak

────────────────────────────────────────────────────────────────────
The headers we care about
────────────────────────────────────────────────────────────────────
  Strict-Transport-Security  forces HTTPS for return visits
  Content-Security-Policy    controls which scripts/styles may load
  X-Content-Type-Options     disables MIME-sniffing
  X-Frame-Options            controls iframe embedding (clickjacking)
  Referrer-Policy            limits Referer leakage
  Permissions-Policy         disables browser features the page does
                             not need (camera, microphone, etc.)

Each rule has a severity (high / medium / low). The score is the
percentage of weighted points the site earned. The grade comes from
the score: 90+ A, 80+ B, 70+ C, 60+ D, otherwise F. Mozilla's HTTP
Observatory inspired the idea, but the points and cut-offs are our
own, so you cannot compare its grades with ours

────────────────────────────────────────────────────────────────────
What this script does NOT do
────────────────────────────────────────────────────────────────────
  - It does not crawl the site, only the URL you give it
  - It does not judge a CSP, it only checks that there is one. The one
    part it reads is `frame-ancestors`, which replaces X-Frame-Options
  - It does not test for actual XSS or open redirects

This is foundational: learn the headers, then graduate to bigger
tools like the HTTP Observatory or `securityheaders.com`

────────────────────────────────────────────────────────────────────
What this file exposes
────────────────────────────────────────────────────────────────────
  HeaderRule        — one rule (header name, severity, description, ...)
  HeaderFinding     — the result of evaluating one rule
  ScanReport        — full report (url, status_code, findings, score, grade)
  evaluate_header() — run one rule against a set of headers
  scan()            — fetch a URL and run every rule
  main()            — CLI entry point used by `headers <url>`
"""

# Standard library: parse command-line flags like `--timeout 5` into
# a tidy object so we do not have to slice `sys.argv` by hand.
import argparse
# Standard library: regular expressions, a small language for describing
# text. We use `re.search` to check that a header's value is a good one,
# e.g. that the HSTS `max-age` is above zero.
import re
# Standard library: access to interpreter internals — we use it to exit
# the process with a specific status code.
import sys
# Standard library: a decorator that turns a class into a small,
# immutable data record without writing `__init__` boilerplate.
from dataclasses import dataclass
# Standard library: a type hint that pins a value to a small fixed
# set of strings (here: severity levels like "high"/"low"). Mypy
# catches typos.
from typing import Literal

# Third-party (httpx): the HTTP client that actually fetches the URL.
# Modern replacement for `requests` — supports timeouts and HTTP/2.
import httpx
# Third-party (rich): the printer that draws colored output to the
# terminal, with full Unicode and width handling.
from rich.console import Console
# Third-party (rich): draws a bordered box around content — we use
# it for the summary banner at the top of the report.
from rich.panel import Panel
# Third-party (rich): builds the colored ASCII table that lists each
# header finding with its severity.
from rich.table import Table
# Third-party (rich): a piece of text that rich prints exactly as it is.
# We use it for anything that came from the server or the user.
from rich.text import Text

# =============================================================================
# Severity type — three valid values
# =============================================================================
# Literal["high", "medium", "low"] is a type hint that says "this string
# can ONLY be one of these three values." Mypy will catch typos like
# "hgih" at edit time. We chose Literal over an Enum because Carter's
# style guide prefers Literals for small fixed sets

Severity = Literal["high", "medium", "low"]
Status = Literal["ok", "weak", "missing"]


# =============================================================================
# HeaderRule — one rule we evaluate against the response
# =============================================================================


@dataclass(frozen = True, slots = True)
class HeaderRule:
    """
    A single security-header check

    `frozen=True` makes the dataclass immutable — once created, its
    fields cannot change. `slots=True` makes instances lightweight in
    memory. Together these two flags create a clean "value object"

    Fields
    ------
    header
        The HTTP header name to look for (case-insensitive)
    severity
        How important the header is. Drives the point value below
    description
        One sentence explaining what the header does. It is here for
        people reading the rules table — the report does not print it
    recommendation
        Concrete fix the user should apply if the header is missing or
        weak. Printed at the end of the report
    must_match
        Regex pattern (case-insensitive) the value must match to be
        `ok`. If it does not match, we report `weak` instead. The
        default ``\\S`` means "any character that is not a space," so
        every value passes except a blank one
    csp_directive
        Optional. Some headers have a newer version that lives inside
        the Content-Security-Policy. When a site sends that directive,
        browsers ignore the old header, so we grade the directive
    """
    header: str
    severity: Severity
    description: str
    recommendation: str
    must_match: str = r"\S"
    csp_directive: str | None = None


# =============================================================================
# The rules table — single source of truth for what we check
# =============================================================================
# Adding a header to this list is the only change needed to extend
# the scanner. The check logic is generic — it walks this list at
# runtime and applies each rule the same way
#
# Several rules below use a regex, a pattern that describes text. The
# pieces you need to read them:
#   ^      the start of the value      .      any character
#   $      the end of the value        \s     a space
#   (a|b)  either a or b               \(     a real parenthesis
#   x?     an x, or nothing            [\w-]  a letter, a digit, _ or -
#   x*     any number of x, or none    [^,;]  anything except , and ;
#   x+     one x or more               (?=x)  an x comes next
#                                      (?!x)  no x comes next
#
# You will also see patterns that allow for a comma. When a server sends
# the same header twice, httpx hands us both values with a comma between

RULES: list[HeaderRule] = [
    HeaderRule(
        header = "Strict-Transport-Security",
        severity = "high",
        description = (
            "Tells the browser to ONLY connect over HTTPS for the "
            "next N seconds, defeating SSL-stripping attacks"
        ),
        recommendation = (
            "Add: Strict-Transport-Security: "
            "max-age=31536000; includeSubDomains"
        ),
        # `max-age=0` switches HSTS off, so we need a number above zero.
        # The other settings count too. Browsers throw the whole header
        # away if a `;` is missing, if someone typed a comma instead, or
        # if max-age is there twice. So we describe the value from start
        # to end. Every other setting is one word, `[^\s,;]+`, but not
        # max-age again, and a `;` keeps it apart from the next one.
        # Python joins these three pieces into one pattern
        must_match = (
            # The settings before the number, if there are any
            r'^\s*(((?!max-age)[^\s,;]+\s*)?;\s*)*'
            # The number, with or without quotes. `[1-9]` is a digit
            # that is not zero, and `\d*` is any digits after it
            r'max-age\s*=\s*"?0*[1-9]\d*"?\s*'
            # The settings after it. Then the value ends, or a second
            # header starts. Browsers ignore that one
            r'(;\s*((?!max-age)[^\s,;]+\s*)?)*($|,.*max-age)'
        ),
    ),
    HeaderRule(
        header = "Content-Security-Policy",
        severity = "high",
        description = (
            "Controls which scripts, styles, frames, and connections "
            "the browser may load — the strongest XSS defense"
        ),
        recommendation = (
            "Add a Content-Security-Policy that disallows "
            "'unsafe-inline' and limits sources to trusted origins"
        ),
        # No must_match here. Judging a CSP takes much more than one
        # pattern, so any CSP that is not blank passes
    ),
    HeaderRule(
        header = "X-Content-Type-Options",
        severity = "medium",
        description = (
            "Stops browsers from second-guessing the Content-Type "
            "and treating a .txt file as HTML — defeats MIME-sniffing"
        ),
        recommendation = "Add: X-Content-Type-Options: nosniff",
        # The value must be exactly `nosniff`. Without `^` and `(,|$)`
        # the pattern would also find it inside longer values such as
        # `nosniff;`, which browsers ignore
        must_match = r"^\s*nosniff\s*(,|$)",
    ),
    HeaderRule(
        header = "X-Frame-Options",
        severity = "medium",
        description = (
            "Prevents another site from embedding this page in an "
            "iframe, defeating clickjacking attacks"
        ),
        recommendation = (
            "Add: X-Frame-Options: DENY, or put frame-ancestors 'none' "
            "in your Content-Security-Policy. If both are there, "
            "browsers only obey the second one"
        ),
        # Browsers obey only DENY and SAMEORIGIN. Anything else, such as
        # the old ALLOW-FROM, counts as no header at all
        must_match = r"(^|,)\s*(deny|sameorigin)\s*(,|$)",
        csp_directive = "frame-ancestors",
    ),
    HeaderRule(
        header = "Referrer-Policy",
        severity = "low",
        description = (
            "Limits how much of the current URL leaks to other sites "
            "when the user clicks an outbound link"
        ),
        recommendation = (
            "Add: Referrer-Policy: strict-origin-when-cross-origin"
        ),
        # The other policies, such as `unsafe-url`, send more of the URL
        # or send it over plain HTTP. A site may list several policies.
        # Browsers use the last one they know, so we look at the end (`$`)
        must_match = (
            r"(^|,)\s*(no-referrer|same-origin|"
            r"strict-origin|strict-origin-when-cross-origin)\s*$"
        ),
    ),
    HeaderRule(
        header = "Permissions-Policy",
        severity = "low",
        description = (
            "Disables browser features the page does not use "
            "(camera, microphone, geolocation, payments, etc.)"
        ),
        recommendation = (
            "Add: Permissions-Policy: "
            "camera=(), microphone=(), geolocation=()"
        ),
        # Each feature says who may use it: `()` is nobody, `self` is
        # this site, and a quoted address is that site. We want at least
        # one such limit. `camera=*` sets none, it lets everybody in
        must_match = (
            # Browsers throw the whole header away over one typo, such as
            # a `;` between two features or `'none'` in quotes. So we look
            # ahead over the whole value first. A feature is at the start
            # or after a comma, and it begins with its name and a `=`
            r"^(?=((^|,)\s*[\w-]+="
            # Then comes a list in parentheses, or a single word
            r"(\([^()']*\)|[^\s,;()']+)"
            # It may also say where browsers should send reports. That is
            # the only `;` that belongs in this header
            r"(;\s*report-to=[^\s,;]+)?\s*)+$)"
            # Then we search for a limit. A `*` in a list lets everybody
            # in too, except in an address like "https://*.example.com"
            r'.*=(self|"|\(([^()*]|/\*)*\))'
        ),
    ),
]


# =============================================================================
# Severity → points. Drives the final score
# =============================================================================
# Each present-and-correct header earns its full points; weak presence
# earns half points; missing earns zero. Total achievable = sum of
# all rule points. The score is earned * 100 / total, rounded

SEVERITY_POINTS: dict[Severity,
                      int] = {
                          "high": 30,
                          "medium": 15,
                          "low": 5,
                      }


# =============================================================================
# HeaderFinding — the result of evaluating one rule
# =============================================================================


@dataclass(frozen = True, slots = True)
class HeaderFinding:
    """
    Outcome of running one HeaderRule against the response headers

    Fields
    ------
    rule
        The rule we evaluated. Carrying it inside the finding means
        the renderer never has to look up the rule again
    status
        "ok"      — the value matches must_match, or the CSP directive
                    that replaces this header protects the page
        "weak"    — header (or directive) is present but the value
                    does not protect
        "missing" — neither one is in the response at all
    actual_value
        Whatever the server actually sent for this header, or None
        when the header was missing entirely
    note
        Short human-readable explanation. Shown in the last column of
        the table
    """
    rule: HeaderRule
    status: Status
    actual_value: str | None
    note: str


# =============================================================================
# ScanReport — the full result returned by scan()
# =============================================================================


@dataclass(frozen = True, slots = True)
class ScanReport:
    """
    A full scan result for one URL

    The `score` and `grade` properties are computed on demand from
    the findings, so they always reflect whatever the rules table
    looked like at scan time
    """
    url: str
    final_url: str
    status_code: int
    findings: list[HeaderFinding]

    @property
    def score(self) -> int:
        """
        Return a 0–100 score reflecting the weighted findings

        Formula
        -------
            earned = full points for every "ok"
                   + half points for every "weak"
                   + zero  for every "missing"
            score  = earned * 100 / total, rounded to a whole number
        """
        total = sum(SEVERITY_POINTS[f.rule.severity] for f in self.findings)
        # Guard against a report with no findings — would only matter if
        # someone empties RULES while testing. We cannot divide by zero
        if total == 0:
            return 0

        earned = 0.0
        for finding in self.findings:
            full = SEVERITY_POINTS[finding.rule.severity]
            if finding.status == "ok":
                earned += full
            elif finding.status == "weak":
                earned += full / 2
            # "missing" earns 0 — no else branch needed

        # Round-half-up via int(x + 0.5) avoids Python's banker's
        # rounding, which would map round(0.5) -> 0 and round(2.5) -> 2
        # — surprising for a score that should always round up at the
        # .5 boundary. Multiply BEFORE dividing: a computer cannot store
        # 57.5 / 100 exactly, and that tiny error would turn 57.5 points
        # into 57.49999 and lose the round-up
        return int(earned * 100 / total + 0.5)

    @property
    def grade(self) -> str:
        """
        Map the score to a letter grade A–F
        """
        score = self.score
        if score >= 90:
            return "A"
        if score >= 80:
            return "B"
        if score >= 70:
            return "C"
        if score >= 60:
            return "D"
        return "F"


# =============================================================================
# Header evaluation — pure function, no I/O
# =============================================================================
# Splitting this out from scan() makes it trivially testable: pass in
# a rule and a dict of headers, get back a finding. No network needed


def _find_header(name: str, response_headers: dict[str, str]) -> str | None:
    """
    Look up one header by name, or return None if it is not there

    HTTP header names are case-insensitive per RFC 9110 — `HSTS` and
    `hsts` and `Hsts` are the same header. We normalize both sides
    to lowercase before comparing
    """
    target = name.lower()

    # Walk the response headers manually instead of building a
    # case-insensitive dict. The input is always a plain dict here —
    # scan() converts httpx's Headers object before calling us, so
    # tests can pass any dict[str, str] without ceremony
    for header, value in response_headers.items():
        if header.lower() == target:
            return value
    return None


def _find_csp_directive(
    name: str,
    response_headers: dict[str,
                           str],
) -> list[str] | None:
    """
    Return one CSP directive as a list of words, or None if it is not there

    A CSP is a list of directives with a semicolon between them. Each one
    is a name followed by its values, so ``frame-ancestors 'self' https:``
    comes back as ``["frame-ancestors", "'self'", "https:"]``
    """
    csp = _find_header("Content-Security-Policy", response_headers) or ""

    # A server may send several CSPs, which reach us joined by commas,
    # so we cut the text at both characters
    for directive in re.split("[;,]", csp):
        words = directive.lower().split()
        if words and words[0] == name:
            return words
    return None


# In a CSP, these words mean "every website." A directive that contains
# one of them does not keep anybody out
EVERY_WEBSITE: set[str] = {"*", "http:", "https:", "http://*", "https://*"}


def evaluate_header(
    rule: HeaderRule,
    response_headers: dict[str,
                           str],
) -> HeaderFinding:
    """
    Apply a single HeaderRule to a set of response headers
    """
    actual_value = _find_header(rule.header, response_headers)

    # If the CSP has a replacement for this header, grade that. Browsers
    # stop looking at the header itself, whatever it says
    if rule.csp_directive is not None:
        directive = _find_csp_directive(rule.csp_directive, response_headers)
        if directive is not None:
            # isdisjoint means "these two have no word in common"
            protects = EVERY_WEBSITE.isdisjoint(directive)
            return HeaderFinding(
                rule = rule,
                status = "ok" if protects else "weak",
                actual_value = actual_value,
                note = f"Browsers use the CSP instead: `{' '.join(directive)}`",
            )

    if actual_value is None:
        return HeaderFinding(
            rule = rule,
            status = "missing",
            actual_value = None,
            note = f"Header `{rule.header}` is not set",
        )

    # re.search looks for the pattern anywhere in the value. A pattern
    # that must cover the whole value has to say so with `^` and `$`
    if re.search(rule.must_match, actual_value, re.IGNORECASE):
        return HeaderFinding(
            rule = rule,
            status = "ok",
            actual_value = actual_value,
            note = "Present",
        )

    return HeaderFinding(
        rule = rule,
        status = "weak",
        actual_value = actual_value,
        note = f"Present but not a safe value (got `{actual_value}`)",
    )


# =============================================================================
# scan() — fetch the URL and apply every rule
# =============================================================================


# A polite, identifiable User-Agent. Some servers block requests with
# the default httpx UA or no UA at all
DEFAULT_USER_AGENT: str = (
    "http-headers-scanner/1.0 "
    "(+https://github.com/CarterPerez-dev/Cybersecurity-Projects)"
)

# A redirect is the server saying "not here, try this other URL." A
# broken server can send us in circles, so we give up after this many
MAX_REDIRECTS: int = 20


def _fetch(url: str, timeout: float, user_agent: str) -> httpx.Response:
    """
    Request `url`, follow any redirects, and return the last response

    We never download the page itself. We do not need it, and it could be
    a huge file or one that never ends
    """
    with httpx.Client(
            timeout = timeout,
            headers = {"User-Agent": user_agent},
    ) as client:
        request = client.build_request("GET", url)
        for _ in range(MAX_REDIRECTS + 1):
            # stream=True hands us the response as soon as the headers
            # are in. close() then hangs up before the page follows
            response = client.send(request, stream = True)
            response.close()
            # After a redirect, httpx has the next request ready for us.
            # None means this was the last stop
            if response.next_request is None:
                return response
            request = response.next_request
    raise httpx.TooManyRedirects(
        f"Gave up after {MAX_REDIRECTS} redirects",
        request = request,
    )


def scan(
    url: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
) -> ScanReport:
    """
    Fetch `url` once and grade its response headers

    Parameters
    ----------
    url
        Full URL including the scheme. Bare hostnames like
        "example.com" are NOT supported because we cannot guess
        whether the user wanted http or https
    timeout
        Seconds to wait each time the server goes quiet. This is not a
        limit on the whole scan: a server that keeps sending a little
        at a time can take longer. Default 10
    user_agent
        Sent as the User-Agent header. Some sites serve different
        responses to bots; the default identifies us honestly

    Returns
    -------
    ScanReport
        Containing the findings, status code, and final URL after
        any redirects

    Raises
    ------
    httpx.RequestError
        On DNS failure, connection refusal, timeout, etc.
    httpx.InvalidURL, ValueError
        When the URL makes no sense, e.g. it has a word as the port
    ImportError, OSError, ValueError
        When this computer has a proxy or certificate setting that
        httpx cannot use

    The CLI catches all of these to print a clean error message
    """
    # http://example.com often redirects to https://example.com. We grade
    # the FINAL URL, not the first one, because that is the one users
    # actually see
    response = _fetch(url, timeout, user_agent)

    # httpx Headers object behaves like a dict for our purposes.
    # dict(response.headers) gives us a regular dict[str, str]
    response_headers = dict(response.headers)

    # Run every rule against the response. List comprehension is
    # cleaner than a for-loop with .append() here
    findings = [evaluate_header(rule, response_headers) for rule in RULES]

    return ScanReport(
        url = url,
        final_url = str(response.url),
        status_code = response.status_code,
        findings = findings,
    )


# =============================================================================
# CLI rendering — keeps display logic out of the data layer
# =============================================================================


# How each status / severity should be colored in the terminal
STATUS_COLORS: dict[Status,
                    str] = {
                        "ok": "green",
                        "weak": "yellow",
                        "missing": "red",
                    }

GRADE_COLORS: dict[str,
                   str] = {
                       "A": "bright_green",
                       "B": "green",
                       "C": "yellow",
                       "D": "red",
                       "F": "bright_red",
                   }


def _as_plain_text(value: str, style: str = "") -> Text:
    """
    Make text from outside this program safe to print

    In a normal string, rich reads ``[red]`` as "switch to red," and it
    crashes on a closing tag like ``[/x]`` that has nothing to close. It
    never looks for tags inside a Text object
    """
    # A server can also hide control codes in a header, for example the
    # one that clears your screen. We show those as an escape such as
    # \x1b instead of sending them to the terminal. Characters outside
    # plain English get the same treatment, because Python crashes when
    # the terminal cannot show them. ascii() returns the escape in
    # quotes, and [1:-1] cuts the quotes off
    safe = "".join(
        char if char.isascii() and char.isprintable() else ascii(char)[1 :-1]
        for char in value
    )
    return Text(safe, style = style)


def _render_report(report: ScanReport, console: Console) -> None:
    """
    Print the scan report as a rich table plus a grade panel
    """
    # soft_wrap=True stops rich from breaking a long URL into pieces, so
    # you can still copy it in one go
    console.print(
        _as_plain_text(
            f"Headers for {report.final_url} (HTTP {report.status_code})",
            style = "bold cyan",
        ),
        soft_wrap = True,
    )

    # The header table — one row per rule
    table = Table(show_lines = False)
    table.add_column("header", style = "bold white", no_wrap = True)
    table.add_column("status", no_wrap = True)
    table.add_column("severity", no_wrap = True)
    table.add_column("note", style = "dim")

    for finding in report.findings:
        status_color = STATUS_COLORS[finding.status]
        table.add_row(
            finding.rule.header,
            f"[{status_color}]{finding.status}[/{status_color}]",
            finding.rule.severity,
            _as_plain_text(finding.note),
        )
    console.print(table)

    # Browsers IGNORE HSTS received over plain HTTP per RFC 6797 §8.1
    # — if the final response was served over http://, any HSTS grade
    # above is misleading. Warn so the user does not walk away with a
    # false sense of security
    if report.final_url.startswith("http://"):
        console.print(
            "[yellow]Note:[/yellow] this response was served over plain "
            "HTTP. Browsers IGNORE HSTS over HTTP, so any HSTS grade "
            "above is misleading until the site enforces HTTPS"
        )

    # The grade panel — big, color-coded, eye-catching
    grade_color = GRADE_COLORS[report.grade]
    panel = Panel(
        f"[bold {grade_color}]Grade: {report.grade}[/bold {grade_color}]\n"
        f"Score: {report.score} / 100",
        title = "Result",
        border_style = grade_color,
    )
    console.print(panel)

    # Print recommendations for any non-ok findings, so the user has
    # an action list — what to add or fix
    actionable = [f for f in report.findings if f.status != "ok"]
    if actionable:
        console.print("\n[bold]Recommendations:[/bold]")
        for finding in actionable:
            console.print(
                f"  - [yellow]{finding.rule.header}[/yellow] -> "
                f"{finding.rule.recommendation}"
            )


# =============================================================================
# argparse plumbing — broken out so tests can call it directly
# =============================================================================


# Longer waits than an hour are surely a typo, and far larger numbers
# crash the networking code
MAX_TIMEOUT_SECONDS: float = 3600.0


def _timeout_seconds(text: str) -> float:
    """
    Turn the text after --timeout into a number of seconds
    """
    try:
        seconds = float(text)
    except ValueError:
        seconds = 0.0
    # float() fails on "soon" but accepts "-1", "inf" and "nan" (not a
    # number). This one check stops all of them, because comparing with
    # nan is never true. argparse prints our message and exits with 2
    if not 0 < seconds <= MAX_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError(
            f"must be a number of seconds above 0, up to {MAX_TIMEOUT_SECONDS:.0f}"
        )
    return seconds


def _build_argument_parser() -> argparse.ArgumentParser:
    """
    Construct the argparse parser used by main()
    """
    parser = argparse.ArgumentParser(
        prog = "headers",
        description = (
            "Scan a URL for HTTP security headers and grade the result A to F."
        ),
    )
    parser.add_argument(
        "url",
        help = "Full URL to scan (must include http:// or https://).",
    )
    parser.add_argument(
        "--timeout",
        type = _timeout_seconds,
        default = 10.0,
        help = "Seconds to wait each time the server goes quiet (default: 10).",
    )
    return parser


# =============================================================================
# main() — exit codes mean something
# =============================================================================
# 0 → grade A or B (green light for CI)
# 1 → grade C or D (worth a look)
# 2 → grade F, or the scan failed and there is no grade (fail loudly)


def main() -> int:
    """
    CLI entry point — return an exit code reflecting the scan result
    """
    parser = _build_argument_parser()
    args = parser.parse_args()
    console = Console()

    # Catch every way a scan can fail so the user sees a clean message
    # instead of a raw traceback. We let the original message bubble
    # through after our prefix — the underlying error usually has
    # useful detail (DNS failure, connection refused, etc.).
    # The exit code matters too. When Python crashes it exits with 1,
    # and here 1 means "grade C or D," so a script would mistake the
    # crash for a result
    try:
        report = scan(args.url, timeout = args.timeout)
    except (
            httpx.RequestError,  # the network
            httpx.InvalidURL,  # the URL itself
            ImportError,  # a proxy that needs an extra package
            OSError,  # a certificate file that is missing or broken
            ValueError,  # a host name or proxy address that makes no sense
    ) as exc:
        # Programs have two output channels. Errors belong on the second,
        # stderr, so they still show up on screen when the user saves the
        # report with `> report.txt`
        Console(stderr = True).print(
            "[red]Request failed:[/red]",
            _as_plain_text(f"{type(exc).__name__}: {exc}"),
        )
        return 2

    _render_report(report, console)

    if report.grade in ("A", "B"):
        return 0
    if report.grade in ("C", "D"):
        return 1
    return 2


# Standard "if invoked directly as a script" guard — lets the file be
# imported by tests without firing main()
if __name__ == "__main__":
    sys.exit(main())
