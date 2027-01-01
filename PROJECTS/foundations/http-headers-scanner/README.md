```ruby
██╗  ██╗███████╗ █████╗ ██████╗ ███████╗██████╗ ███████╗
██║  ██║██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗██╔════╝
███████║█████╗  ███████║██║  ██║█████╗  ██████╔╝███████╗
██╔══██║██╔══╝  ██╔══██║██║  ██║██╔══╝  ██╔══██╗╚════██║
██║  ██║███████╗██║  ██║██████╔╝███████╗██║  ██║███████║
╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝╚══════╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Foundations-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/foundations/http-headers-scanner)
[![Tier: Foundations](https://img.shields.io/badge/Tier-Foundations-00C9A7?style=flat&logo=bookstack&logoColor=white)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/foundations)
[![Python 3.13](https://img.shields.io/badge/Python-3.13-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Tests](https://img.shields.io/badge/tests-pytest-0A9EDC?style=flat&logo=pytest&logoColor=white)](https://pytest.org)
[![Lint](https://img.shields.io/badge/lint-ruff%20%2B%20mypy%20%2B%20pylint-D7FF64?style=flat)](https://github.com/astral-sh/ruff)
[![HTTP Client](https://img.shields.io/badge/httpx-0.28+-1f5582?style=flat)](https://www.python-httpx.org/)

> Fetch a URL once and grade its HTTP security headers A through F with a small weighted rubric.

*This is a quick overview, security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

> [!NOTE]
> **Foundations tier**, this project is built for someone who has never written Python before. The source code is heavily commented as a teaching aid, the `learn/` folder explains every concept from zero, and the whole tool is one readable file. If you already know Python, the natural next step is [`PROJECTS/foundations/password-manager`](../password-manager), the hardest foundations project, which adds Argon2id, AES-GCM, and on-disk state.

## What It Does

- Performs one polite HTTPS request to the URL you provide and inspects the response headers, without downloading the page
- Grades six security-critical headers against a weighted rubric (high = 30 pts, medium = 15 pts, low = 5 pts)
- Reports each finding as `ok`, `weak`, or `missing` with a one-line explanation of why
- Computes a 0 to 100 score and maps it to an A through F letter grade (90+ = A, 80+ = B, etc.)
- Catches values that look fine but do nothing, like `Strict-Transport-Security: max-age=0` or `X-Frame-Options: ALLOW-FROM ...`, and flags them as `weak`, not `ok`
- Grades `frame-ancestors` in the Content-Security-Policy instead of `X-Frame-Options` when a site sends it, because browsers do the same
- Follows redirects and grades the **final** URL, the one your browser would actually land on
- Prints a colored Rich table plus a grade panel plus a recommendation list for every non-`ok` finding
- Returns meaningful exit codes: `0` for A/B, `1` for C/D, `2` for F or a failed scan, useful in CI pipelines

## The Headers It Grades

| Header | Severity | What it stops |
|---|---|---|
| `Strict-Transport-Security` | high | SSL stripping on coffee-shop wifi |
| `Content-Security-Policy` | high | XSS via injected `<script>` tags |
| `X-Content-Type-Options` | medium | MIME-sniffing of uploaded files |
| `X-Frame-Options` | medium | Clickjacking via hidden iframes |
| `Referrer-Policy` | low | Leaking full URLs to other sites via the Referer header, the default in older browsers |
| `Permissions-Policy` | low | Compromised third-party scripts abusing camera/mic/etc. |

Every header maps to a real attack class with a real history. The [`01-CONCEPTS.md`](learn/01-CONCEPTS.md) module walks through each one with concrete attack examples.

## Quick Start

```bash
./install.sh
just run -- https://example.com
# prints a table of six headers, a grade from A to F, and what to fix
```

If `./install.sh` had to install `uv` or `just`, the terminal you ran it in cannot find them yet. Open a new terminal, or run the `export PATH=...` line the script prints, before the second command.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Demo URLs

Start with these four and compare what they send:

| URL | What to look for |
|---|---|
| `https://github.com` | A large site with a lot to protect. How many of the six does it send? |
| `https://web.dev` | Google's guide to building websites. Does it follow its own advice? |
| `https://example.com` | A page with no logins and no scripts. Do missing headers matter here? |
| `http://neverssl.com` | Plain HTTP on purpose. Look for the note under the table |

The table does not promise any grades, because sites change their headers whenever they like.

```bash
just run -- https://github.com
just run -- https://example.com
just run -- https://web.dev --timeout 5
just run -- http://neverssl.com
```

> [!IMPORTANT]
> Always include the `http://` or `https://` scheme. The scanner refuses bare hostnames like `github.com` because it cannot guess which scheme you meant, and guessing wrong is exactly the SSL-stripping problem HSTS exists to prevent.

## Sample Output

A made-up shop with two headers left to fix:

```
Headers for https://shop.example.com/ (HTTP 200)
┏━━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ header                    ┃ status  ┃ severity ┃ note                        ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ Strict-Transport-Security │ ok      │ high     │ Present                     │
│ Content-Security-Policy   │ ok      │ high     │ Present                     │
│ X-Content-Type-Options    │ ok      │ medium   │ Present                     │
│ X-Frame-Options           │ ok      │ medium   │ Browsers use the CSP        │
│                           │         │          │ instead: `frame-ancestors   │
│                           │         │          │ 'none'`                     │
│ Referrer-Policy           │ weak    │ low      │ Present but not a safe      │
│                           │         │          │ value (got `unsafe-url`)    │
│ Permissions-Policy        │ missing │ low      │ Header `Permissions-Policy` │
│                           │         │          │ is not set                  │
└───────────────────────────┴─────────┴──────────┴─────────────────────────────┘
╭─────────────────────────────────── Result ───────────────────────────────────╮
│ Grade: A                                                                     │
│ Score: 93 / 100                                                              │
╰──────────────────────────────────────────────────────────────────────────────╯

Recommendations:
  - Referrer-Policy -> Add: Referrer-Policy: strict-origin-when-cross-origin
  - Permissions-Policy -> Add: Permissions-Policy: camera=(), microphone=(),
geolocation=()
```

## Exit Codes

The scanner returns shell-friendly exit codes so you can wire it into CI:

| Grade | Exit code | Meaning |
|---|---|---|
| A, B | `0` | Green light, no action needed |
| C, D | `1` | Worth investigating, often acceptable depending on context |
| F, or the scan failed | `2` | Hard fail, must fix. When there is no grade at all, the reason is on stderr |

This line fails the build only on an F or an error:

```bash
just run -- https://my-deployed-site.com || [ $? -eq 1 ]
```

GitHub Actions and most other CI systems stop at the first command that does not exit with `0`. The part after `||` lets a C or D through.

## Tooling

- `just` lists the available recipes
- `just test` runs pytest (takes about a second, no network needed)
- `just lint` runs ruff, pylint, and mypy in strict mode
- `just ci` lints and tests in one command
- `just format` runs `yang` (needs the internet, because it comes from GitHub)
- `just run -- <url>` scans a URL

## Requirements

- [`uv`](https://github.com/astral-sh/uv), modern Python package manager (auto-installed by `./install.sh`).
- [`just`](https://github.com/casey/just), command runner (auto-installed by `./install.sh`).
- `curl`, `tar`, and `gzip`. `./install.sh` downloads and unpacks `uv` and `just` with them, and tells you how to install one that is missing.
- **Python 3.13+**, which uv finds on your computer or downloads for you. An older Python next to it does no harm.
- A working internet connection to install, to scan, and to run `just format` (the scanner makes one real HTTPS request per scan, but the test suite mocks the network with `respx` and runs fully offline).

No git, no compilers, no system libraries. The project is one Python file plus tests.

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation, written for someone who has never touched Python before.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Quick start, prerequisites, expected output, common first-run problems |
| [01 - Concepts](learn/01-CONCEPTS.md) | What HTTP is, what a header is, each security header with the real attack it stops (SSL stripping, clickjacking, MIME sniffing, XSS, referer leakage) |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | The four-stage pipeline, dataclasses as value objects, the I/O fence pattern (functional core / imperative shell) |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Function-by-function walkthrough, every Python feature explained when first encountered, plus test patterns and tooling |
| [04 - Challenges](learn/04-CHALLENGES.md) | Twelve extension ideas, from "add a seventh header rule" up through "wrap it in a FastAPI service with rate limiting" |

## Real-World Context

This scanner is a teaching-scale version of tools that do the same job at production scale:

- **[Mozilla's HTTP Observatory](https://developer.mozilla.org/en-US/observatory)**, the canonical version, with deeper CSP analysis and checks for cookies and redirects. It starts every site at 100 and takes points off, so its grades and ours are not comparable: a score of 65 is a D here and a B- there.
- **[securityheaders.com](https://securityheaders.com)**, simpler UI, same idea.
- **[nmap http-security-headers script](https://nmap.org/nsedoc/scripts/http-security-headers.html)**, for command-line workflows.

Once you understand how this scanner makes decisions, those tools become readable instead of magical. The [04-CHALLENGES.md](learn/04-CHALLENGES.md) module includes ideas for growing this project toward what Observatory does.

## See Also

- [`PROJECTS/foundations/hash-identifier`](../hash-identifier), the easier foundations project, pure logic and no network at all.
- [`PROJECTS/foundations/password-manager`](../password-manager), the hardest foundations project, covers Argon2id, AES-GCM, and on-disk vaults.
- [`PROJECTS/advanced/bug-bounty-platform`](../../advanced/bug-bounty-platform), what a serious web-security tool looks like once it grows up.

## License

AGPL 3.0
