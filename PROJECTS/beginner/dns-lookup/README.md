```ruby
██████╗ ███╗   ██╗███████╗██╗      ██████╗  ██████╗ ██╗  ██╗██╗   ██╗██████╗
██╔══██╗████╗  ██║██╔════╝██║     ██╔═══██╗██╔═══██╗██║ ██╔╝██║   ██║██╔══██╗
██║  ██║██╔██╗ ██║███████╗██║     ██║   ██║██║   ██║█████╔╝ ██║   ██║██████╔╝
██║  ██║██║╚██╗██║╚════██║██║     ██║   ██║██║   ██║██╔═██╗ ██║   ██║██╔═══╝
██████╔╝██║ ╚████║███████║███████╗╚██████╔╝╚██████╔╝██║  ██╗╚██████╔╝██║
╚═════╝ ╚═╝  ╚═══╝╚══════╝╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%234-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/dns-lookup)
[![Python](https://img.shields.io/badge/Python-3.13+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![PyPI](https://img.shields.io/pypi/v/dnslookup-cli?color=3775A9&logo=pypi&logoColor=white)](https://pypi.org/project/dnslookup-cli/)

> Professional DNS query CLI with Rich terminal output, reverse lookups, and WHOIS integration.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

**[Screenshots & demo →](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/dns-lookup/DEMO.md)**

## What It Does

- Query A, AAAA, MX, NS, TXT, CNAME, and SOA records with colored table output
- Reverse DNS lookup to resolve IP addresses back to hostnames
- Trace DNS resolution path from root servers to authoritative nameservers, following CNAMEs and trying the next nameserver when one fails
- Batch lookups with concurrent queries for processing domain lists
- WHOIS integration for domain registration information
- JSON export for scripting and pipeline integration

## Quick Start

```bash
uv tool install dnslookup-cli
dnslookup query example.com
```

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Commands

| Command | Description |
|---------|-------------|
| `dnslookup query` | Query DNS records for a domain with colored table output |
| `dnslookup reverse` | Resolve an IP address back to its hostname |
| `dnslookup trace` | Trace the DNS resolution path from root to authoritative servers |
| `dnslookup batch` | Query multiple domains concurrently from a file |
| `dnslookup whois` | Retrieve WHOIS registration information for a domain |

`query`, `reverse`, and `batch` ask the DNS server of your system, or the one you name with `--server`. It takes an IP address, such as `--server 8.8.8.8`, and works even if your system has no working DNS server.

`query` and `batch` take a list of the record types above, such as `--type A,MX`. `trace` takes a single type, which can be any that DNS has, such as `--type CAA`.

International names are looked up the way a browser does it. `faß.de` and `fass.de` are two different domains, and you get the one you typed.

The list for `batch` is a UTF-8 text file with one domain per line. Empty lines and lines that start with `#` are skipped.

## Scripting

Every command takes `--json`. The JSON goes to stdout, while progress, warnings, and errors about the command itself go to stderr, so the output can be piped:

```bash
dnslookup query example.com --type MX --json | jq -r '.records[].value'
dnslookup batch domains.txt --type MX --json | jq -r '.[] | .domain, .records[].value'
dnslookup batch domains.txt --type A,AAAA --output results.json
```

`batch` always gives an array, even for a list with one domain. The other commands give one object. An MX value of `.` means that the domain accepts no mail.

A lookup that failed is listed under `errors` (`error` for `trace` and `whois`) and is never reported as a missing record. The exit code tells a script the same thing:

| Exit code | Meaning |
|-----------|---------|
| `0` | Every lookup was answered, even if the domain has no record of that type |
| `1` | A lookup failed, the name does not exist, `reverse`, `trace`, or `whois` found nothing, or a file cannot be read or written |
| `2` | The command line was invalid, for example `--type NOPE` or `--server dns.google` |

`batch` exits with `1` if any domain had an error, and still prints or saves the results of all the others. It checks the `--output` path before the first lookup. If saving fails anyway, for example because the disk is full, it prints the JSON so that the results are not lost.

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/dns-lookup/learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/dns-lookup/learn/01-CONCEPTS.md) | Security theory and real-world breaches |
| [02 - Architecture](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/dns-lookup/learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/dns-lookup/learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/dns-lookup/learn/04-CHALLENGES.md) | Extension ideas and exercises |


## License

AGPL 3.0
