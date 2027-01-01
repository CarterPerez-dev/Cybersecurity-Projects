"""
ⒸAngelaMos | 2026
cli.py

Typer CLI application for DNS lookups

Defines the dnslookup CLI using Typer with five commands: query, reverse,
trace, batch, and whois. Each command shows a Rich spinner during the
operation, then either renders formatted terminal output or JSON depending
on the --json flag. The batch command also supports writing JSON to a file
with --output.

Results go to stdout and everything else goes to stderr, so the output of
--json can be piped into another program. A command exits with 1 when a
lookup failed, the name does not exist, or a file cannot be used, and with 2
when its options are invalid. Typer would count a file without read permission
as an invalid option, even the one that batch only writes to. That check is
turned off for both files, and read_domains(), check_output(), and
save_results() report every problem with them.

What is looked up is often pasted, and white space comes along with it. So
target_callback() takes it off, and rejects what is empty then, because DNS
takes an empty name for the root. --server and --type drop white space as well.

Key exports:
  app - The Typer application instance, used as the entry point in __main__.py

Connects to:
  resolver.py - calls lookup(), reverse_lookup(), trace_dns(), batch_lookup(), is_record_type()
  output.py - calls all print_* functions and results_to_json(), trace_to_json()
  rdap_lookup.py - calls lookup_registration()
  whois_lookup.py - calls print_whois_result(), whois_to_json()
  __init__.py - imports __version__ for the --version flag
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import time
from pathlib import Path
from typing import Annotated, NoReturn

import typer

from dnslookup import __version__
from dnslookup.output import (
    console,
    error_console,
    fixed_label,
    plain,
    print_batch_progress_header,
    print_batch_results,
    print_errors,
    print_header,
    print_json,
    print_results_table,
    print_reverse_result,
    print_summary,
    print_trace_result,
    print_warning,
    results_to_json,
    trace_to_json,
)
from dnslookup.rdap_lookup import lookup_registration
from dnslookup.resolver import (
    ALL_RECORD_TYPES,
    DNSResult,
    RecordType,
    batch_lookup,
    is_record_type,
    lookup,
    reverse_lookup,
    trace_dns,
)
from dnslookup.whois_lookup import print_whois_result, whois_to_json


app = typer.Typer(
    name = "dnslookup",
    help =
    "[bold green]DNS Lookup Tool[/bold green] - Professional DNS query CLI with clean output",
    rich_markup_mode = "rich",
    no_args_is_help = True,
)


def version_callback(value: bool) -> None:
    """
    Display version and exit
    """
    if value:
        console.print(
            fixed_label(
                f"[bold cyan]dnslookup[/bold cyan] version [green]{__version__}[/green]"
            )
        )
        raise typer.Exit()


def target_callback(value: str) -> str:
    """
    Take the white space off a pasted name, address, or URL, and refuse one that is empty
    """
    target = value.strip()
    if not target:
        raise typer.BadParameter("it is empty")

    return target


def server_callback(value: str | None) -> str | None:
    """
    Accept a DNS server only by its IP address, without the white space around it
    """
    if value is None:
        return None

    server = value.strip()
    try:
        ipaddress.ip_address(server)
    except ValueError:
        raise typer.BadParameter(f"{value!r} is not an IP address") from None

    return server


def trace_type_callback(value: str) -> str:
    """
    Accept one record type, which can be any that DNS has, without the white space around it
    """
    record_type = value.strip()
    if not is_record_type(record_type):
        raise typer.BadParameter(f"{value!r} is not a DNS record type")

    return record_type


def fail(message: str) -> NoReturn:
    """
    Print an error to stderr and exit with 1
    """
    error_console.print(fixed_label("[red]Error:[/red]"), message)
    raise typer.Exit(1)


def parse_record_types(types_str: str) -> list[RecordType]:
    """
    Parse comma separated record types string, in which a type counts once
    """
    if types_str.strip().upper() == "ALL":
        return list(ALL_RECORD_TYPES)

    names = dict.fromkeys(name.strip() for name in types_str.upper().split(","))
    types = [RecordType(name) for name in names if name in RecordType]

    if not types:
        raise typer.BadParameter(
            f"{types_str!r} has no supported record type. Use ALL or any of {', '.join(RecordType)}.",
            param_hint = "--type",
        )

    for name in names:
        if name not in RecordType:
            print_warning(f"Unknown record type '{name}', skipping")

    return types


def read_domains(file: Path) -> list[str]:
    """
    Read one domain per line, without empty lines and comments
    """
    try:
        text = file.read_text(encoding = "utf-8-sig")
    except OSError as e:
        fail(f"Cannot read {file}: {e.strerror}")
    except UnicodeDecodeError as e:
        line_number = e.object.count(b"\n", 0, e.start) + 1
        fail(f"Cannot read {file}: line {line_number} is not valid UTF-8")

    lines = [line.strip() for line in text.split("\n")]
    return [line for line in lines if line and not line.startswith("#")]


def check_output(path: Path) -> None:
    """
    Stop before the lookups if their results could not be saved afterwards
    """
    try:
        path.stat()
        is_usable = not path.is_dir() and os.access(path, os.W_OK)
    except FileNotFoundError:
        is_usable = os.access(path.parent, os.W_OK)
    except OSError as e:
        fail(f"Cannot write {path}: {e.strerror}")

    if not is_usable:
        fail(f"Cannot write {path}: it has to be a writable file in an existing folder")


def save_results(results: list[DNSResult], path: Path) -> None:
    """
    Write results to a file, or print them if that fails so that they are not lost
    """
    payload = results_to_json(results)
    try:
        path.write_text(payload, encoding = "utf-8")
    except OSError as e:
        print_json(payload)
        fail(f"Cannot write {path}: {e.strerror}")

    error_console.print(
        fixed_label("[green]:heavy_check_mark:[/green] Results saved to"),
        plain(str(path),
              "magenta"),
    )


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-v",
            help = "Show version and exit",
            callback = version_callback,
            is_eager = True,
        ),
    ] = None,
) -> None:
    """
    [bold green]DNS Lookup Tool[/bold green]

    Query DNS records, perform reverse lookups, trace resolution paths,
    and retrieve WHOIS information with nice terminal output.
    """
    pass


@app.command()
def query(
    domain: Annotated[
        str,
        typer.Argument(help = "Domain name to query",
                       callback = target_callback),
    ],
    record_type: Annotated[
        str,
        typer.Option(
            "--type",
            "-t",
            help = "Record types to query (A,AAAA,MX,NS,TXT,CNAME,SOA or ALL)",
        ),
    ] = "ALL",
    server: Annotated[
        str | None,
        typer.Option(
            "--server",
            "-s",
            help = "IP address of the DNS server to use (e.g., 8.8.8.8)",
            callback = server_callback,
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            help = "Query timeout in seconds",
        ),
    ] = 5.0,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            "-j",
            help = "Output results as JSON",
        ),
    ] = False,
) -> None:
    """
    [bold cyan]Query DNS records[/bold cyan] for a domain.

    Examples:
        dnslookup query example.com
        dnslookup query example.com --type A,MX
        dnslookup query example.com --server 8.8.8.8 --json
    """
    record_types = parse_record_types(record_type)

    with error_console.status(f"Querying {domain}..."):
        result = asyncio.run(lookup(domain, record_types, server, timeout))

    if json_output:
        print_json(results_to_json(result))
    else:
        print_header(domain)
        print_results_table(result)
        print_errors(result)
        print_summary(result)

    if result.errors:
        raise typer.Exit(1)


@app.command()
def reverse(
    ip: Annotated[
        str,
        typer.Argument(
            help = "IP address for reverse lookup",
            callback = target_callback,
        ),
    ],
    server: Annotated[
        str | None,
        typer.Option(
            "--server",
            "-s",
            help = "IP address of the DNS server to use",
            callback = server_callback,
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            help = "Query timeout in seconds",
        ),
    ] = 5.0,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            "-j",
            help = "Output results as JSON",
        ),
    ] = False,
) -> None:
    """
    [bold cyan]Reverse DNS lookup[/bold cyan] for an IP address.

    Examples:
        dnslookup reverse 8.8.8.8
        dnslookup reverse 2606:4700:4700::1111
    """
    with error_console.status(f"Resolving {ip}..."):
        result = asyncio.run(reverse_lookup(ip, server, timeout))

    if json_output:
        print_json(results_to_json(result))
    else:
        print_reverse_result(result)

    if result.errors:
        raise typer.Exit(1)


@app.command()
def trace(
    domain: Annotated[
        str,
        typer.Argument(help = "Domain to trace",
                       callback = target_callback),
    ],
    record_type: Annotated[
        str,
        typer.Option(
            "--type",
            "-t",
            help = "Record type to trace (default: A)",
            callback = trace_type_callback,
        ),
    ] = "A",
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            "-j",
            help = "Output results as JSON",
        ),
    ] = False,
) -> None:
    """
    [bold cyan]Trace DNS resolution path[/bold cyan] from root to authoritative servers.

    Shows the complete resolution chain including root servers, TLD servers,
    and authoritative nameservers.

    Examples:
        dnslookup trace example.com
        dnslookup trace example.com --type MX
    """
    with error_console.status(f"Tracing {domain}..."):
        result = trace_dns(domain, record_type.upper())

    if json_output:
        print_json(trace_to_json(result))
    else:
        print_trace_result(result)

    if result.error:
        raise typer.Exit(1)


@app.command()
def batch(
    file: Annotated[
        Path,
        typer.Argument(
            help = "File containing domains (one per line)",
            readable = False,
        ),
    ],
    record_type: Annotated[
        str,
        typer.Option(
            "--type",
            "-t",
            help = "Record types to query",
        ),
    ] = "A,MX,NS",
    server: Annotated[
        str | None,
        typer.Option(
            "--server",
            "-s",
            help = "IP address of the DNS server to use",
            callback = server_callback,
        ),
    ] = None,
    timeout: Annotated[
        float,
        typer.Option(
            "--timeout",
            help = "Query timeout in seconds",
        ),
    ] = 5.0,
    output: Annotated[
        Path | None,
        typer.Option(
            "--output",
            "-o",
            help = "Output file for JSON results",
            readable = False,
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            "-j",
            help = "Output results as JSON to stdout",
        ),
    ] = False,
) -> None:
    """
    [bold cyan]Batch DNS lookup[/bold cyan] for multiple domains from a file.

    The file should contain one domain per line in UTF-8. Empty lines and
    lines starting with # are ignored.

    Examples:
        dnslookup batch domains.txt
        dnslookup batch domains.txt --type A,MX --output results.json
    """
    domains = read_domains(file)
    if output:
        check_output(output)

    if not domains:
        print_warning("No domains found in file")

    record_types = parse_record_types(record_type)

    start_time = time.perf_counter()
    with error_console.status(f"Querying {len(domains)} domains..."):
        results = asyncio.run(batch_lookup(domains, record_types, server, timeout))
    elapsed_ms = (time.perf_counter() - start_time) * 1000

    if output:
        save_results(results, output)

    if json_output:
        print_json(results_to_json(results))
    elif domains and not output:
        print_batch_progress_header(len(domains))
        print_batch_results(results, record_types, elapsed_ms)

    failed = sum(1 for result in results if result.errors)
    if failed:
        print_warning(f"{failed} of {len(results)} domains had errors")
        raise typer.Exit(1)


@app.command()
def whois(
    domain: Annotated[
        str,
        typer.Argument(
            help = "Domain, URL, or IP address to look up",
            callback = target_callback,
        ),
    ],
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            "-j",
            help = "Output results as JSON",
        ),
    ] = False,
) -> None:
    """
    [bold cyan]WHOIS lookup[/bold cyan] for domain registration information.

    Shows registrar, creation date, expiration date, name servers,
    and other registration details. Asks the registry over RDAP, the
    successor of WHOIS, and over WHOIS where RDAP has no answer.

    Examples:
        dnslookup whois example.com
        dnslookup whois google.com --json
    """
    with error_console.status(f"Looking up WHOIS for {domain}..."):
        result = lookup_registration(domain)

    if json_output:
        print_json(whois_to_json(result))
    else:
        print_whois_result(result)

    for warning in result.warnings:
        print_warning(warning)

    if result.error:
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
