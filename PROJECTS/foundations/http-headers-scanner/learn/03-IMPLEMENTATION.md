# Implementation Walkthrough

This file walks through the actual code in `http_headers_scanner.py` (and a bit of `test_http_headers_scanner.py`) line by line. By the end you should understand every piece of the file: what it does, why it is there, and what would break if you removed it.

This is the longest file in the learn folder. Take it in chunks. The order below matches the order things appear in the source.

## 0. Reading conventions

Each section names a function, class, or constant from `http_headers_scanner.py`. Open the file in your editor on the side and search for the name. The code excerpts in this guide are the real code, shown without its comments. Read the comments in the file too, because they explain details that this guide leaves out.

## 1. The file docstring

The file starts with a long triple-quoted string. In Python, a string at the very top of a file is called the **module docstring**. It is the official place to explain what the file is about.

```python
"""
©AngelaMos | 2026
http_headers_scanner.py

Scan a URL and grade its HTTP security headers A–F

When a browser asks a website for a page, the server sends back the
page itself PLUS a bunch of metadata called "HTTP response headers."
...
"""
```

A few things to notice:

- **The first three lines are the project's standard file header.** Every file in the project starts this way: a copyright line, a blank-ish line, the filename. The `©AngelaMos | 2026` part is the project's branding, not something you would normally see in a generic Python tutorial.
- **The body is unusually long for a docstring.** Most files have a one-line summary. This one is detailed because it is a teaching project. The docstring is the first thing any reader sees (`help(http_headers_scanner)` prints it, IDEs show it on hover), so we use it to teach.
- **It ends with a list of "what this file exposes."** This is a real convention. Tells readers what they can import from the module without scrolling through all of it.

## 2. Imports

```python
import argparse
import re
import sys
from dataclasses import dataclass
from typing import Literal

import httpx
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
```

PEP 8 (Python's style guide) wants imports grouped into three sections separated by blank lines:

1. **Standard library**: things that ship with Python. Here: `argparse`, `re`, `sys`, `dataclasses`, `typing`.
2. **Third-party**: things you installed with `uv` / `pip`. Here: `httpx`, `rich`.
3. **Local**: things from this same project. We have none.

`re` is the standard library's regular-expression module. We use `re.search(pattern, value, re.IGNORECASE)` inside `evaluate_header()` to check whether a header's value matches a rule's required pattern. Regexes give us a way to express "max-age must be a number above zero" in one pattern, instead of having to parse the HSTS directive structure ourselves.

Each module is imported with a tight inline comment explaining what we use it for. Beginners often ask "what does `import` even do?" Short answer: it tells Python "go find this module and make its names available in this file." `import argparse` makes `argparse.ArgumentParser` available. `from dataclasses import dataclass` makes the bare name `dataclass` available so we can use `@dataclass` directly without writing `@dataclasses.dataclass`.

## 3. The Severity and Status types

```python
Severity = Literal["high", "medium", "low"]
Status = Literal["ok", "weak", "missing"]
```

These are **type aliases**. They give a friendly name to a more complex type. Anywhere you write `Severity` from now on, the type checker reads `Literal["high", "medium", "low"]`.

The reason `Literal` exists: a regular `str` means "any string." If we annotated `severity: str`, then `severity = "hgih"` would compile fine and only blow up at runtime when something tried to look it up. With `severity: Severity`, mypy refuses to let `"hgih"` near the field. The typo is caught at edit time.

This is more discipline than most beginner Python you will see online. It is a deliberate choice for a teaching project: we want you to absorb the habit early.

## 4. `HeaderRule` dataclass

```python
@dataclass(frozen=True, slots=True)
class HeaderRule:
    header: str
    severity: Severity
    description: str
    recommendation: str
    must_match: str = r"\S"
    csp_directive: str | None = None
```

A dataclass is a regular class that has the boring parts (constructor, equality, string repr) written for you by the `@dataclass` decorator. We covered the `frozen` and `slots` flags in `02-ARCHITECTURE.md`. The short version: `frozen` prevents anyone from modifying the fields after construction, `slots` makes the instances smaller in memory.

The fields:

- **`header`**: the HTTP header name we are looking for. Stored with canonical casing (e.g. `"Strict-Transport-Security"`) but compared case-insensitively at lookup time.
- **`severity`**: drives the score. `"high"` = 30 points, `"medium"` = 15, `"low"` = 5.
- **`description`**: one sentence explaining the header. Currently used for documentation; we could also render it in the table.
- **`recommendation`**: what to add to fix a missing or weak header. Shown in the "Recommendations" section at the bottom of the output.
- **`must_match`**: optional. A regex pattern the value must match (case-insensitive) to be considered `ok`. If you leave it out, you get `r"\S"`, which means "any character that is not a space." So a rule without a pattern accepts every value except a blank one.
- **`csp_directive`**: optional. The name of the CSP directive that replaces this header. Only the `X-Frame-Options` rule sets it.

The parts after the `=` are **default values**. They mean you can construct a `HeaderRule` without specifying those fields. Only fields with defaults can be omitted at construction time.

The `r` in front of `r"\S"` makes it a **raw string**. Python normally treats a backslash as the start of a special character (`"\n"` is a line break). In a raw string a backslash is just a backslash, which is what a regex needs.

## 5. The `RULES` table

```python
RULES: list[HeaderRule] = [
    HeaderRule(
        header="Strict-Transport-Security",
        severity="high",
        ...
        must_match=(
            r'^\s*(((?!max-age)[^\s,;]+\s*)?;\s*)*'
            r'max-age\s*=\s*"?0*[1-9]\d*"?\s*'
            r'(;\s*((?!max-age)[^\s,;]+\s*)?)*($|,.*max-age)'
        ),
    ),
    HeaderRule(
        header="Content-Security-Policy",
        severity="high",
        ...
    ),
    HeaderRule(
        header="X-Content-Type-Options",
        severity="medium",
        ...
        must_match=r"^\s*nosniff\s*(,|$)",
    ),
    ...
]
```

This is the **single source of truth** for which headers we check. The list-of-dataclasses pattern is one of the most useful in Python: each entry is structured, immutable, and easy to add to.

A pattern detail: we use **keyword arguments** for every field, not positional. We write `HeaderRule(header="...", severity="...", ...)`, not `HeaderRule("...", "...", ...)`. Why? Two reasons:

1. **Readability.** When someone reads the code, they see `severity="high"` and know exactly what the second value means. Positional `("Strict-Transport-Security", "high", ...)` makes them count fields.
2. **Refactor safety.** If you add a new field later (say `references: list[str]`), positional calls might land the new value in the wrong place. Keyword calls are unambiguous.

Why is this list at module level, not inside a function? Because it never changes. Building it once at import time is cheaper than rebuilding it on every scan. It is also accessible to the test suite (`from http_headers_scanner import RULES`).

### 5.1 Reading the patterns

The `nosniff` pattern shows why these are more than plain words. `re.search` looks for a pattern anywhere in the text, so the pattern `"nosniff"` would also be happy with `nosniff;` or `donosniff`, and browsers ignore both. The extra pieces pin it down:

| Piece | Meaning |
|---|---|
| `^` | the start of the value |
| `\s*` | any number of spaces, or none |
| `nosniff` | exactly these letters |
| `(,\|$)` | then a comma, or the end of the value |

Why a comma? A server can send the same header twice, and httpx hands us both values joined by a comma. Browsers look at the first `nosniff` value, so we do too.

Long patterns are written in pieces. Python joins strings that stand next to each other, so every piece can have its own comment in the source. Two of the long ones need a closer look.

The **HSTS** pattern describes the value from start to end: the settings before `max-age`, the number itself, and the settings after it. In the number, `"?` means "a quote, or nothing," `[1-9]` is one digit that is not zero, and `\d*` is any number of digits after it. Every other setting is `(?!max-age)[^\s,;]+`. The second half of that is one word: some characters, but no space, comma, or semicolon. If a semicolon is missing, two words stand next to each other, and the pattern does not fit. The first half means "but not max-age," because browsers accept that setting only once.

The **Permissions-Policy** pattern reads the value twice. `(?=...)` means "look ahead, then come back." So the first pass checks that the whole value is a list of features with commas between them, and the second pass starts from the front again and searches for one feature with a limit.

### 5.2 A pattern can be too slow

The text we search comes from somebody else's server, and it can be 100 KB long. Suppose we took both `(?!max-age)` out of the HSTS pattern, and a server sent `max-age=1;` nine thousand times with a typo at the end. `re.search` would try every one of them as the number and read the rest of the text each time, only to meet the same typo. That takes about half a minute, and a server that wants to annoy you can do it on purpose.

This is called **ReDoS**, short for "regular expression denial of service." Watch out for patterns that can start in many places and have to read far ahead from each of them. `test_a_huge_header_does_not_keep_us_busy` fails if one of our long patterns gets that slow.

## 6. `SEVERITY_POINTS` mapping

```python
SEVERITY_POINTS: dict[Severity, int] = {
    "high": 30,
    "medium": 15,
    "low": 5,
}
```

A dictionary mapping each severity to its point value. Notice the type annotation: `dict[Severity, int]`. That tells the type checker "keys must be `"high"` / `"medium"` / `"low"`, values must be ints." If you tried to add `"critical": 50` to this dict, mypy would refuse: `"critical"` is not in the `Severity` Literal type.

Why a dict and not a function with three if statements? Because it is data, not logic. Data driven code is easier to extend (add another severity, edit one line) and easier to test (you can assert the exact point values).

## 7. `HeaderFinding` dataclass

```python
@dataclass(frozen=True, slots=True)
class HeaderFinding:
    rule: HeaderRule
    status: Status
    actual_value: str | None
    note: str
```

A finding is the result of evaluating one rule against one response. It carries:

- **`rule`**: the rule that was evaluated. Storing the whole rule inside the finding (rather than just its name) means the renderer never has to do a second lookup to know the severity or recommendation.
- **`status`**: one of `"ok"`, `"weak"`, `"missing"`. The Literal type catches typos.
- **`actual_value`**: whatever the server actually sent. `None` if the header was missing.
- **`note`**: a short human-friendly string. Shown in the table.

Why is `actual_value` typed `str | None`? Because the field is genuinely sometimes a string and sometimes nothing. `None` is Python's way of saying "no value." The type `str | None` makes that explicit. Anywhere you use `finding.actual_value`, the type checker forces you to either handle the None case or assert that it cannot be None.

The `|` syntax (e.g. `str | None`) is the modern way (Python 3.10+). The older way was `Optional[str]` from the `typing` module. Both work; the new syntax is shorter.

## 8. `ScanReport` dataclass with computed properties

```python
@dataclass(frozen=True, slots=True)
class ScanReport:
    url: str
    final_url: str
    status_code: int
    findings: list[HeaderFinding]

    @property
    def score(self) -> int:
        ...

    @property
    def grade(self) -> str:
        ...
```

A report has four stored fields plus two computed properties.

### 8.1 Why `final_url` is separate from `url`

`url` is what the user typed. `final_url` is where they ended up after redirects. They are often the same. They are different when, say, `http://example.com/` redirects to `https://example.com/`. We track both because:

- Comparing the two tells you whether a redirect happened. Nothing in the scanner does that yet, but challenge 7 will.
- The grade really belongs to the final URL (the redirected destination is what their browser actually shows). That is the one the report prints.

### 8.2 The `score` property

```python
@property
def score(self) -> int:
    total = sum(SEVERITY_POINTS[f.rule.severity] for f in self.findings)
    if total == 0:
        return 0

    earned = 0.0
    for finding in self.findings:
        full = SEVERITY_POINTS[finding.rule.severity]
        if finding.status == "ok":
            earned += full
        elif finding.status == "weak":
            earned += full / 2

    return int(earned * 100 / total + 0.5)
```

Step by step:

1. **`@property`** on the line above turns the method into something you access without parentheses. `report.score`, not `report.score()`. Looks like a field, computed on demand.
2. **`total = sum(SEVERITY_POINTS[f.rule.severity] for f in self.findings)`** computes the total achievable points by walking the findings, because every finding carries its rule. The expression inside `sum(...)` is a **generator expression**: it produces one number per finding (the point value for its rule's severity), then sum adds them up. With the current 2-high, 2-medium, 2-low rules, total = 100. Why not walk `RULES`? Because that list can change after the scan, and then an old report would get a new score.
3. **`if total == 0: return 0`** is a guard. If somebody emptied the rules table, the report would have no findings, and we would otherwise divide by zero. Returning zero is a safe answer.
4. **The main loop** walks every finding. For each one, look up the full point value for its rule's severity. If status is `ok`, add the full points. If `weak`, add half. If `missing`, add nothing (no explicit branch; the variable is unchanged).
5. **`int(earned * 100 / total + 0.5)`** is the final score. The `+ 0.5` then `int(...)` is a manual round-half-up. We use it because Python's built-in `round()` uses banker's rounding (round half to even), which would map `round(0.5)` to `0` and `round(2.5)` to `2`. Mathematically defensible (it cancels out bias over a large sample) but surprising at the `.5` boundary, where a score should always round up.

The order in that last line matters. `earned / total * 100` looks like the same math, but computers store most fractions with a tiny error. Try it in Python: `57.5 / 100 * 100` gives `57.49999999999999`, and the site with 57.5 points would get a 57. Multiplying first avoids the fraction: `57.5 * 100 / 100` gives exactly `57.5`, which rounds up to 58.

### 8.3 The `grade` property

```python
@property
def grade(self) -> str:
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
```

Notice that each branch `return`s directly, so there are no `elif`s and no final `else`. This is a common idiom called **early return**. The function reads top to bottom: as soon as a condition matches, you are done. It also avoids "arrow code" where each branch is more indented than the last.

Notice also that **we call `self.score` once**, store the result, then compare it up to four times. If we wrote `if self.score >= 90:` etc., the property would re-run each time. For a tiny score function it would not matter, but the habit of caching repeated expensive lookups is worth forming early.

## 9. `evaluate_header()`: the heart of the scanner

This is the **pure function** at the core of everything. No network. No prints. Just rule plus headers in, finding out.

```python
def evaluate_header(
    rule: HeaderRule,
    response_headers: dict[str, str],
) -> HeaderFinding:
    actual_value = _find_header(rule.header, response_headers)

    if rule.csp_directive is not None:
        directive = _find_csp_directive(rule.csp_directive, response_headers)
        if directive is not None:
            protects = EVERY_WEBSITE.isdisjoint(directive)
            return HeaderFinding(
                rule=rule,
                status="ok" if protects else "weak",
                actual_value=actual_value,
                note=f"Browsers use the CSP instead: `{' '.join(directive)}`",
            )

    if actual_value is None:
        return HeaderFinding(
            rule=rule,
            status="missing",
            actual_value=None,
            note=f"Header `{rule.header}` is not set",
        )

    if re.search(rule.must_match, actual_value, re.IGNORECASE):
        return HeaderFinding(
            rule=rule,
            status="ok",
            actual_value=actual_value,
            note="Present",
        )

    return HeaderFinding(
        rule=rule,
        status="weak",
        actual_value=actual_value,
        note=f"Present but not a safe value (got `{actual_value}`)",
    )
```

First it looks the header up. Then there are four ways out, in order:

1. **Replaced by the CSP.** Only a rule with a `csp_directive` can end here. If the site's CSP contains that directive, browsers ignore the header, so we grade the directive and stop. Section 9.2 has the details.
2. **Missing.** The lookup returned `None`, so the server never sent this header.
3. **Present with a good value.** `re.search(pattern, value, re.IGNORECASE)` found the rule's pattern in the value. Return `ok`.
4. **Present with any other value.** The header is there but does not protect anybody, like `max-age=0`. Return `weak` and show the value.

### 9.1 `_find_header()`: the lookup

```python
def _find_header(name: str, response_headers: dict[str, str]) -> str | None:
    target = name.lower()

    for header, value in response_headers.items():
        if header.lower() == target:
            return value
    return None
```

**The case-insensitive lookup.** HTTP header names are case insensitive per RFC 9110. Different servers return them with different casings. Some return `Strict-Transport-Security`, some `strict-transport-security`, some even `STRICT-TRANSPORT-SECURITY` (rare but legal). Lowercasing both sides is the simplest portable way to handle this.

We could have used a case-insensitive dict (httpx returns one), but the function should accept a plain dict for testing purposes. In practice `scan()` already converts the response headers to a plain `dict[str, str]` before calling `evaluate_header`, so this function never sees an `httpx.Headers` object directly — but the contract is "any `dict[str, str]` works," which is what makes hand-built test inputs trivial.

**Why we `return` inside the loop.** Once we found the header, we have what we need, and `return` ends the function on the spot. Python only reaches the last line, `return None`, when the loop finished without finding anything.

### 9.2 `_find_csp_directive()`: when the CSP takes over

```python
def _find_csp_directive(
    name: str,
    response_headers: dict[str, str],
) -> list[str] | None:
    csp = _find_header("Content-Security-Policy", response_headers) or ""

    for directive in re.split("[;,]", csp):
        words = directive.lower().split()
        if words and words[0] == name:
            return words
    return None


EVERY_WEBSITE: set[str] = {"*", "http:", "https:", "http://*", "https://*"}
```

A CSP is a list of directives with semicolons between them, for example `default-src 'self'; frame-ancestors 'none'`. We cut it at the semicolons (and at commas, because a server that sends two CSPs reaches us as one text with a comma in the middle), split each piece into words, and look for the piece whose first word is the name we want. For that example and the name `frame-ancestors`, the result is `["frame-ancestors", "'none'"]`. The `or ""` covers a site without a CSP: splitting an empty text finds nothing, and we return `None`.

Back in `evaluate_header()`, `EVERY_WEBSITE.isdisjoint(directive)` asks "do these two have no word in common?" `EVERY_WEBSITE` is a **set**, a collection made for questions like this one. If the directive contains `*` or one of the other open words, everybody may frame the page, and the finding is `weak`.

### 9.3 A few details

**The f-strings in `note`.** An f-string is a string with `{expression}` placeholders that get filled in at runtime. `f"Header `{rule.header}` is not set"` becomes `Header `Strict-Transport-Security` is not set` if the rule's header is HSTS. The backticks around the header name make it look monospaced if the renderer happens to be markdown-aware, and it generally helps the eye.

**No else branches.** Each branch returns. Once you return, the function is done. No need to write `elif` or `else`. This is the same early-return pattern from the `grade` property.

## 10. `scan()`: the network call

```python
DEFAULT_USER_AGENT: str = (
    "http-headers-scanner/1.0 "
    "(+https://github.com/CarterPerez-dev/Cybersecurity-Projects)"
)

MAX_REDIRECTS: int = 20


def _fetch(url: str, timeout: float, user_agent: str) -> httpx.Response:
    with httpx.Client(
        timeout=timeout,
        headers={"User-Agent": user_agent},
    ) as client:
        request = client.build_request("GET", url)
        for _ in range(MAX_REDIRECTS + 1):
            response = client.send(request, stream=True)
            response.close()
            if response.next_request is None:
                return response
            request = response.next_request
    raise httpx.TooManyRedirects(
        f"Gave up after {MAX_REDIRECTS} redirects",
        request=request,
    )


def scan(
    url: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
) -> ScanReport:
    response = _fetch(url, timeout, user_agent)

    response_headers = dict(response.headers)
    findings = [evaluate_header(rule, response_headers) for rule in RULES]

    return ScanReport(
        url=url,
        final_url=str(response.url),
        status_code=response.status_code,
        findings=findings,
    )
```

### 10.1 The User-Agent

The User-Agent string identifies who is making the request. Browsers send things like `Mozilla/5.0 (X11; Linux x86_64) ...`. Our scanner sends `http-headers-scanner/1.0 (+https://...)`. This is polite for two reasons:

- Server operators reading their access logs can tell who is hitting them and check our project page if they wonder why.
- Some sites block the default httpx UA. A custom UA is more likely to get a real response.

### 10.2 The `*,` in the signature

```python
def scan(
    url: str,
    *,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
) -> ScanReport:
```

The `*,` between `url` and `timeout` forces callers to pass `timeout` and `user_agent` by keyword. You cannot call `scan("https://example.com", 5.0)`. You have to call `scan("https://example.com", timeout=5.0)`.

Why force that? Because `5.0` does not obviously mean "five seconds of timeout" when you read the call site. `timeout=5.0` does. Keyword-only arguments make call sites more readable and refactor-safe. The cost is a few extra characters (`timeout=`) when calling the function.

### 10.3 `_fetch()`: following redirects

A **redirect** is the server saying "this URL has moved, try this other one." Many sites redirect `http://` to `https://` or `www.` to bare domain. The user typed one URL but their browser would end up on a different one. We want to grade the one their browser would actually see, so we follow along.

After each answer, httpx looks for a redirect and puts the follow-up request into `response.next_request`. If there is one, we send it. If it is `None`, we have arrived and return the response. The `for` loop limits how often we do this, because two pages that redirect to each other would keep us busy forever. The name `_` is what Python programmers call a variable they do not need, here the number of the round.

### 10.4 `_fetch()`: never downloading the page

`stream=True` hands us the response as soon as the headers have arrived. Then `response.close()` hangs up, before the page follows. The simpler `httpx.get(url, follow_redirects=True)` would download the page first, and the page of every redirect on the way, only for us to throw them away. That is a waste for a normal site. For a file of several gigabytes, or a server that never stops sending, it would fill up the memory or never finish. A scanner gets pointed at all kinds of sites, so it should not take more than it needs.

HTTP also has a request that asks for headers only, called HEAD. We do not use it, because servers may answer it differently from GET, and GET is what a browser sends.

### 10.5 What `timeout` really limits

`timeout=10.0` does not mean "the scan takes at most ten seconds." It means "give up when the server has been quiet for ten seconds," once while connecting and again while waiting for each piece of the headers. A server that sends one letter every few seconds can keep us longer than that. If you need a hard limit, set it from the outside, for example with the job timeout of your CI system.

### 10.6 The handoff to the pure layer

```python
response_headers = dict(response.headers)
findings = [evaluate_header(rule, response_headers) for rule in RULES]
```

These two lines are the "leave I/O world, enter pure world" handoff we talked about in the architecture file. `dict(response.headers)` converts the httpx Headers object into a plain dict. The list comprehension on the next line runs `evaluate_header()` for each rule.

A **list comprehension** is shorthand for "make a list by running an expression over each item in a source." The equivalent for-loop would be:

```python
findings = []
for rule in RULES:
    findings.append(evaluate_header(rule, response_headers))
```

Same result, more lines. The comprehension is preferred when the body is one expression.

## 11. Rendering

```python
STATUS_COLORS: dict[Status, str] = {
    "ok": "green",
    "weak": "yellow",
    "missing": "red",
}

GRADE_COLORS: dict[str, str] = {
    "A": "bright_green",
    "B": "green",
    "C": "yellow",
    "D": "red",
    "F": "bright_red",
}


def _as_plain_text(value: str, style: str = "") -> Text:
    safe = "".join(
        char if char.isascii() and char.isprintable() else ascii(char)[1:-1]
        for char in value
    )
    return Text(safe, style=style)


def _render_report(report: ScanReport, console: Console) -> None:
    console.print(
        _as_plain_text(
            f"Headers for {report.final_url} (HTTP {report.status_code})",
            style="bold cyan",
        ),
        soft_wrap=True,
    )

    table = Table(...)
    table.add_column(...)
    ...
    for finding in report.findings:
        status_color = STATUS_COLORS[finding.status]
        table.add_row(..., _as_plain_text(finding.note))
    console.print(table)

    if report.final_url.startswith("http://"):
        console.print(
            "[yellow]Note:[/yellow] this response was served over plain "
            "HTTP. Browsers IGNORE HSTS over HTTP, ..."
        )

    grade_color = GRADE_COLORS[report.grade]
    panel = Panel(...)
    console.print(panel)

    actionable = [f for f in report.findings if f.status != "ok"]
    if actionable:
        console.print("\n[bold]Recommendations:[/bold]")
        for finding in actionable:
            console.print(...)
```

The renderer uses **rich**, a third-party library for pretty terminal output. The patterns:

- **A `Table` object** with columns. You add rows one at a time. `console.print(table)` draws it as a Unicode-bordered table.
- **`[green]something[/green]`** is rich's markup syntax. It is roughly like HTML for terminal colors. `[bold cyan]Result[/bold cyan]` would render "Result" in bold cyan.
- **`Panel(...)`** wraps content in a bordered box.

**Text from outside needs care.** The markup syntax has a catch. If a server sends the header value `[/x]` and we print it as a normal string, rich takes it for a closing tag with nothing to close and crashes. One header would be enough to break the scanner. So everything we did not write ourselves goes through `_as_plain_text()`: the URL in the first line, the note (it can quote the header), and error messages. It does two things:

- It returns a `Text` object. rich prints those as they are and never looks for tags inside.
- It replaces every character that is not plain, visible English text with its code. `"\x1b"` is an invisible character that starts a terminal command such as "clear the screen." In our report it shows up as the four harmless letters `\x1b`.

The `"".join(... for char in value)` part goes through the text one character at a time and glues the results back together. `ascii(char)` returns the code in quotes, and `[1:-1]` cuts off the first and the last character, which are those quotes.

The renderer is intentionally separate from `scan()` and `evaluate_header()`. The pure code does not know or care about colors. If we ever want a JSON output mode for CI, we add a second renderer (`_render_json(report)`) and keep all the other code unchanged.

The `actionable = [f for f in report.findings if f.status != "ok"]` line is another comprehension: build a list of every finding whose status is not `ok`. These are the ones we have recommendations for. If the list is empty (perfect score), we skip the section entirely.

**The HTTP warning.** Right after the table, we check `report.final_url.startswith("http://")`. Per RFC 6797 §8.1, browsers MUST IGNORE the `Strict-Transport-Security` header when it arrives over plain HTTP — only HSTS received over HTTPS counts. So if a user points the scanner at `http://example.com` and the server returns HSTS, that HSTS earns full credit in our grading even though no real browser would honor it. The yellow note makes the caveat visible at the only place that matters: the user-facing report. We do not change the grading logic — one rule, one outcome — but the user sees an honest "this grade is misleading until the site enforces HTTPS" line right next to the score.

## 12. The argparse plumbing

```python
MAX_TIMEOUT_SECONDS: float = 3600.0


def _timeout_seconds(text: str) -> float:
    try:
        seconds = float(text)
    except ValueError:
        seconds = 0.0
    if not 0 < seconds <= MAX_TIMEOUT_SECONDS:
        raise argparse.ArgumentTypeError(
            f"must be a number of seconds above 0, up to {MAX_TIMEOUT_SECONDS:.0f}"
        )
    return seconds


def _build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="headers",
        description="Scan a URL for HTTP security headers and grade the result A to F.",
    )
    parser.add_argument(
        "url",
        help="Full URL to scan (must include http:// or https://).",
    )
    parser.add_argument(
        "--timeout",
        type=_timeout_seconds,
        default=10.0,
        help="Seconds to wait each time the server goes quiet (default: 10).",
    )
    return parser
```

**argparse** is the standard library's command-line argument parser. You declare what your program accepts, argparse handles the rest: parsing, type conversion, generating `--help` output, rejecting bad input.

Two arguments declared:

- **`url`**: positional (no `--` prefix). Required. If the user does not provide it, argparse errors out and prints the usage automatically.
- **`--timeout`**: optional. Defaults to `10.0`. `type=` takes a function that turns the text from the command line into the value we want, here `"5"` into the float `5.0`.

We could have written `type=float`. But `float()` is more generous than it looks. It accepts `"-1"`, `"inf"` (infinity), and `"nan"` ("not a number"), and all of those crash deep inside the networking code. Our own function lets only useful numbers through. When it raises `ArgumentTypeError`, argparse prints the message and exits with code 2:

```
$ just run -- https://example.com --timeout soon
usage: headers [-h] [--timeout TIMEOUT] url
headers: error: argument --timeout: must be a number of seconds above 0, up to 3600
```

The function is intentionally separate from `main()` so tests can build the parser and call `parse_args([...])` on a synthetic list, without having to mess with `sys.argv`.

## 13. `main()`: orchestration

```python
def main() -> int:
    parser = _build_argument_parser()
    args = parser.parse_args()
    console = Console()

    try:
        report = scan(args.url, timeout=args.timeout)
    except (
        httpx.RequestError,
        httpx.InvalidURL,
        ImportError,
        OSError,
        ValueError,
    ) as exc:
        Console(stderr=True).print(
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
```

This function is small on purpose. Its job is to be the glue. Steps:

1. Build the argparse parser. `parse_args()` with no argument reads `sys.argv` implicitly.
2. Create a `Console` (rich's main object for printing).
3. Try to scan. If that fails, print a clean message and return exit code 2.
4. Render the report.
5. Pick an exit code based on the grade.

The parentheses after `except` hold a **tuple** of exception types, and Python catches any of them. `httpx.RequestError` is the parent of every network-related error. The others cover URLs that make no sense and broken settings on this computer. The table in `02-ARCHITECTURE.md` section 9 lists what each one means, and why a forgotten one would look like a grade C or D to a script.

The `try / except` here is the **only** place we catch these errors. We let them propagate from `_fetch()` up through `scan()` up to `main()`. The reason: lower-level functions cannot know what to do with errors. The CLI knows what to do (show the user, exit). The CLI is the right layer to catch.

`Console(stderr=True)` prints to the second output channel every program has. `just run -- <url> > report.txt` sends only the first one, stdout, to the file, so the error message still appears on your screen.

`type(exc).__name__` is "the name of the exception's class as a string." For a connection timeout it would be `ConnectTimeout`. For DNS failure, `ConnectError`. Including this in the output gives the user a clue about what went wrong without dumping a full traceback.

## 14. The script entrypoint

```python
if __name__ == "__main__":
    sys.exit(main())
```

This pattern shows up in every Python script. It means "if this file was invoked directly (not imported as a module), run main."

When you `python http_headers_scanner.py`, Python sets a special variable `__name__` to `"__main__"`. When some other code does `import http_headers_scanner`, `__name__` is set to `"http_headers_scanner"` instead.

So `if __name__ == "__main__":` is "only when running as a script, not when being imported." Tests import the file, so they need `main()` to NOT run automatically.

`sys.exit(main())` calls main, then passes its return value (0, 1, or 2) to the operating system as the exit code.

## 15. The test file walkthrough

The tests live in `test_http_headers_scanner.py`. We will not go through every line, but here are the key patterns.

### 15.1 Fixtures

```python
def _shipped_rule(header: str) -> HeaderRule:
    return next(rule for rule in RULES if rule.header == header)


@pytest.fixture
def hsts_rule() -> HeaderRule:
    return _shipped_rule("Strict-Transport-Security")
```

A **fixture** is pytest's way of saying "before this test runs, set up this thing for it." Any test function that has a parameter named `hsts_rule` will receive whatever this fixture returns. Pytest matches by name.

Notice that the fixture hands out the **real** rule from `RULES`. It would be easy to write a second HSTS rule right here in the test file. But then the tests would check that copy, and they would keep passing after somebody breaks the real one. A test is only worth something if it runs the code your users run.

### 15.2 The pure-function tests

```python
def test_evaluate_header_present_with_a_good_value(hsts_rule: HeaderRule) -> None:
    headers = {"Strict-Transport-Security": "max-age=31536000"}
    finding = evaluate_header(hsts_rule, headers)
    assert finding.status == "ok"
    assert finding.actual_value == "max-age=31536000"
```

Each test follows the **arrange-act-assert** pattern:

1. **Arrange.** Build the input. Here: a tiny dict of headers.
2. **Act.** Call the function under test.
3. **Assert.** Check the result is what we expected.

`assert` is Python's "this must be true or fail the test." If `finding.status != "ok"`, pytest raises an AssertionError and prints what the actual value was.

Because `evaluate_header` is pure, these tests are dead simple. No mocking, no setup beyond the fixture, no teardown.

When many inputs need the same check, we write the test once and give it a list:

```python
@pytest.mark.parametrize(
    "header_line",
    [
        "Strict-Transport-Security: max-age=0; includeSubDomains",
        "X-Content-Type-Options: nosniff;",
        ...
    ],
)
def test_values_that_do_not_protect_are_weak(header_line: str) -> None:
    assert _grade_line(header_line) == "weak"
```

`@pytest.mark.parametrize` runs the test once per item, and each run passes or fails on its own. The items look exactly like the lines a server sends. If you find a value in the wild that the scanner gets wrong, add it here first, watch the test fail, and then fix the rule.

### 15.3 The score and grade tests

The `_make_report` helper builds a synthetic `ScanReport` by pairing each rule with a status. Then the test asks `report.score` and `report.grade` and asserts they are what we expected.

This is the payoff for making `score` and `grade` properties of `ScanReport`: we can test them without running `scan()`. We just hand-build the inputs.

### 15.4 The respx-mocked scan tests

```python
@respx.mock
def test_scan_mocks_a_clean_response_and_grades_it_correctly() -> None:
    respx.get(URL).mock(return_value=httpx.Response(200, headers=GOOD_HEADERS))

    report = scan(URL)

    assert report.status_code == 200
    assert report.score == 100
```

`URL` and `GOOD_HEADERS` are defined at the top of the test file: a made-up address, and one good value for each of the six headers.

The `@respx.mock` decorator above the function tells respx: "during this test, intercept every httpx call and use the routes I set up below."

`respx.get(URL).mock(return_value=httpx.Response(...))` says "when something does an HTTP GET to that URL, hand back this canned response, do not actually go to the internet."

Then `scan(URL)` does its thing. httpx tries to fetch the URL; respx intercepts; the fake response comes back; the rest of the code never knows the difference. We assert on the score.

The redirect test (`test_scan_records_final_url_after_redirect`) sets up two mocked routes: the first returns a 301 to the second, the second returns 200. The scanner follows the redirect, and we assert that `report.final_url` reflects where we ended up.

### 15.5 The command line tests

These tests call `main()` itself, because that is what your users run. The helper `_run_cli()` puts words into `sys.argv`, as if somebody had typed them, and returns the exit code. The built-in `capsys` fixture catches everything the program prints, so a test can look at it.

```python
def test_every_grade_has_its_report_and_exit_code(...) -> None:
    ...
    assert _run_cli(monkeypatch, URL) == int(exit_code)

    printed = capsys.readouterr().out
    assert f"Grade: {grade}" in printed
```

These tests pin down what other programs rely on: which grade gives which exit code, that a failed scan exits with 2 and never with 1, and that errors go to stderr.

## 16. Tooling: lint, type-check, format

The project ships with its quality tools wired up through `just`:

```
just lint    # runs ruff, then pylint, then mypy
just format  # runs yang in place
just test    # runs pytest
just fix     # runs ruff with --fix (auto-fixes what it can)
just ci      # runs lint and test in one go
```

What each tool does:

- **ruff** is a fast Python linter. Catches a long list of style and correctness issues. Modern replacement for flake8.
- **pylint** is a slower, more opinionated linter. Catches different issues than ruff. We run both because their checks complement each other.
- **mypy** is the static type checker. It reads the type annotations and checks every call against them. Catches `severity = "hgih"` typos and many other bugs at edit time. We run it in strict mode, which also complains about a function without annotations, or a `list` that does not say what is in it.
- **yang** is the code formatter, a maintained fork of Google's yapf. It rewrites the file to match a configured style (column limit, indentation, etc.). Means the project has a single consistent look regardless of who wrote each line. It is not on PyPI, the place where uv gets all the other tools, so `just format` downloads it from GitHub with `uvx`. That is a part of uv that runs a tool without adding it to the project.
- **pytest** is the test runner. Discovers files starting with `test_`, runs every function in them whose name starts with `test_`, reports passes and failures.

In a real workflow you would set up a **pre-commit hook** that runs `just lint` and `just test` before each commit, so broken code never gets committed. We have not done that in this project to keep the foundations tier minimal. Until you add one, `just ci` runs both by hand.

## 17. The pyproject.toml

`pyproject.toml` is the modern Python project metadata file. It replaces the old `setup.py` + `setup.cfg` combo. Worth glancing at, even though you do not usually edit it day to day.

Key sections:

- **`[project]`**: name, version, description, Python version requirement, dependencies.
- **`[project.optional-dependencies]`**: tools that end users do not need. Our only group is called `dev` and has pytest, mypy, etc.
- **`[project.scripts]`**: declares the `headers` command-line script. This is why `uv run headers` works: it knows to invoke `http_headers_scanner:main`.
- **`[tool.ruff]`, `[tool.mypy]`, `[tool.pylint.*]`, `[tool.pytest.ini_options]`**: config for each tool. Centralising config in one file is convenient.

## 18. Common pitfalls when extending

A few things that have tripped people up when adding new rules or features:

**Forgetting the scores in the tests.** Currently `RULES` is six rules totalling 100 points. If you add a seventh, the score calculation still works (it sums whatever is in the findings), but the tests that expect exact scores fail. Add a good value for your header to `GOOD_HEADERS` in the test file, then work out the new numbers in `test_half_points_round_up` and `test_every_grade_has_its_report_and_exit_code`. Doing that by hand is a good way to check that you understand the math.

**Adding a rule whose value parsing is non-trivial.** Our `must_match` field is a single regex. That's plenty for "exactly `nosniff`" or "max-age is above zero," but some real headers need much more complex parsing (CSP, for instance, has its own grammar of directives, source expressions, and nonces). If your new rule needs structured parsing, do what `csp_directive` does: add an optional field to `HeaderRule` and a small helper function that does the parsing. Do not write `if rule.header == "..."` inside `evaluate_header()`. It works for every rule because it knows none of them by name.

**Forgetting the case-insensitive comparison.** New code that does `if "X-Frame-Options" in response_headers` will miss servers that return `x-frame-options`, because `response_headers` is a plain dict. Use `_find_header()`, which lowercases both sides.

**Trying to scan multiple URLs without async.** The sync API blocks one URL at a time. Scanning 100 URLs in sequence is slow. If you want concurrency, switch to `httpx.AsyncClient` and use `asyncio.gather`. The challenges file has a sketch of this.

## 19. Debugging tips

When something goes wrong:

**Run with `-v` for pytest verbose output.**
```
uv run pytest -v
```
Shows you each test name as it runs. Easier to spot which one failed.

**Use the `--pdb` flag for an interactive debugger.**
```
uv run pytest --pdb
```
Drops into Python's debugger on the first failing test. Type `l` for the source around the failure, `p variable_name` to inspect, `c` to continue.

**Print the actual headers when the scanner gives wrong results.**
Edit `scan()` to print `response_headers` before the rules run. Run the scanner against a known site. Compare what you see to what your browser's dev tools say. Different User-Agents sometimes get different responses.

**Use `curl -I` as a sanity check.**
```
curl -I https://example.com
```
The `-I` flag fetches only headers. It does so with a HEAD request, and a few servers answer that differently from the GET request that browsers and our scanner send. If the headers do not match what the scanner reports, compare with a real GET before you suspect the scanner:
```
curl -s -o /dev/null -D - https://example.com
```

## 20. Next

Read **[04-CHALLENGES.md](./04-CHALLENGES.md)** for ideas to extend the scanner. Pick one that interests you, try it, and see how the architecture holds up when you push on it.
