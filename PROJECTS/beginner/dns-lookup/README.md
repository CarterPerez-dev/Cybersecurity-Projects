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
- Domain registration information over RDAP, the successor of WHOIS, and over WHOIS where a registry has no RDAP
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
| `dnslookup whois` | Show who registered a domain, through which registrar, and until when |

`query`, `reverse`, and `batch` ask the DNS server of your system, or the one you name with `--server`. It takes an IP address, such as `--server 8.8.8.8`, and works even if your system has no working DNS server.

`query` and `batch` take a list of the record types above, such as `--type A,MX`. `trace` takes a single type, which can be any that DNS has, such as `--type CAA`.

International names are looked up the way a browser does it. `faß.de` and `fass.de` are two different domains, and you get the one you typed. Names with emoji work too. A name with a sign that cannot be sent as it is, such as `½` or a no-break space in the middle, is refused, and the error says why. The [concepts module](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/dns-lookup/learn/01-CONCEPTS.md#international-and-lookalike-names) has the rules.

White space around a pasted name, address, or record type does not matter.

The list for `batch` is a UTF-8 text file with one domain per line. Empty lines and lines that start with `#` are skipped.

`whois` looks up the RDAP server for the ending of the domain in [IANA's list](https://data.iana.org/rdap/dns.json) and asks it over HTTPS. If there is none, or if it gives no usable answer, WHOIS is asked. The output has the same fields either way. You can type a subdomain, paste a URL, or give an IP address, and get the registration of the domain that it leads to: `www.bbc.co.uk` leads to `bbc.co.uk`, and `8.8.8.8` to `dns.google`, because that is its host name. Put a URL in single quotes. Without them, the shell drops a backslash in it, and the rest can lead to another domain.

Whoever runs an IP address chooses its host name, and nothing keeps them from choosing `www.google.com`. So for an IP address, a warning on stderr names the host and the domain whose registration you see. If the lookup of the domain fails, the warning still names the host.

Names such as `my-site.pages.dev` and `my-shop.uk.com` belong to customers of `pages.dev` and `uk.com`. For such a name you get the registration of the domain above it. That says nothing about the customer, and a warning on stderr points it out.

Many owners are hidden, and then there is no registrant in the output or a text such as `REDACTED FOR PRIVACY`. Often only the registrar, the company that sold the domain, knows the owner. If its server gives no answer, you get what the registry has, and a warning on stderr. A registry that has no record of a domain does not prove that the domain is free, because parts of an ending can have a registry of their own. The [concepts module](https://github.com/CarterPerez-dev/Cybersecurity-Projects/blob/main/PROJECTS/beginner/dns-lookup/learn/01-CONCEPTS.md#whois-and-rdap) has an example of each.

The only thing kept between two runs is a copy of IANA's list, which IANA lets expire after a day. It is in the `dnslookup` folder of your system's cache folder, which is `~/.cache` on Linux, `~/Library/Caches` on macOS, and `%LOCALAPPDATA%` on Windows. If `XDG_CACHE_HOME` is set, it is used on Linux and macOS. The domains you look up are not stored.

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
| `2` | The command line was invalid, for example `--type NOPE`, `--server dns.google`, or an empty name |

`batch` exits with `1` if any domain had an error, and still prints or saves the results of all the others. It checks the `--output` path before the first lookup. If saving fails anyway, for example because the disk is full, it prints the JSON so that the results are not lost.

## Upgrading from 0.2

- **Names:** `query`, `trace`, and `reverse` drop white space around a name or an address, as `whois` and `batch` already did. An empty name ends these three and `whois` with exit code `2`. A name with emoji, or with a sign that IDNA 2008 rejects, is sent as you typed it or refused. Version 0.2.0 sent some of these names as another one, so its results for them can belong to another domain. It also looked up a single `@` as the root of DNS, and now that is a name like any other. An escape code above `\127` is refused in a name with letters outside ASCII, where 0.2.0 took it for a letter
- **`whois`:** For `.android`, `.bid`, `.bz`, `.city`, `.group`, `.madrid`, `.pid`, `.ruhr`, `.style`, and `.рус`, only the WHOIS server that IANA names is asked, if there is one. Version 0.2.0 could ask the server of another ending. If it told you that a domain is not there, look it up again. A WHOIS server could also keep 0.2.0 busy for hours with a short reply. Now each reply is read in a second Python process, which the tool starts and stops itself. After 10 seconds the lookup fails with a reason
- **`trace`:** Only the zone whose server had the answer is called authoritative. In the JSON, `is_authoritative` follows the same rule: it is `false` for a server that only refers to others or answers for another zone
- **`--type` and `--server`:** White space around the value is dropped. A type that is named twice is asked and counted once
- **Times:** From one second on, the output shows seconds, such as `10.0s`. The JSON still has milliseconds
- **Colors:** Numbers, addresses, links, file names, and quoted names inside an error or a warning have no color of their own any more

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
