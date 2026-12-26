# Implementation Details

## Core DNS Resolution Implementation

### Single Record Type Query (`query_record_type()` in `resolver.py`)
```python
async def query_record_type(
    name: dns.name.Name,
    record_type: RecordType,
    resolver: dns.asyncresolver.Resolver,
) -> list[DNSRecord]:
    records = []

    try:
        answers = await resolver.resolve(name, record_type.value)

        for rdata in answers:
            value, priority = extract_record_value(rdata, record_type)
            records.append(
                DNSRecord(
                    record_type=record_type,
                    value=value,
                    ttl=answers.rrset.ttl,
                    priority=priority,
                )
            )
    except dns.resolver.NoAnswer as e:
        if is_referral(e.response()):
            raise dns.exception.DNSException(
                "The server only refers to other servers"
            ) from None

    return records  # Empty if the name has no record of this type
```

**Key design decisions:**

1. **Only NoAnswer becomes an empty list**: The server confirmed that the name has no record of this type, so an empty list is the truth. A timeout or SERVFAIL confirms nothing, and NXDOMAIN says the name itself is missing. Those exceptions are left alone and `lookup()` reports them. Catching them here would make a dead network look like a domain without records.

   There is one exception. dnspython also raises NoAnswer for a referral, in which the server only says who else to ask. `is_referral()` looks at the reply, and the function raises an error of its own for it.

2. **TTL from rrset**: `answers.rrset.ttl` gives the TTL for the entire resource record set. All records in an rrset have the same TTL.

3. **Value extraction delegated**: The `extract_record_value()` function handles type-specific parsing. This keeps the query logic clean.

### Multi-Type Concurrent Query (`lookup()` in `resolver.py`)
```python
async def lookup(
    domain: str,
    record_types: list[RecordType] | None = None,
    nameserver: str | None = None,
    timeout: float = 5.0,
) -> DNSResult:
    if record_types is None:
        record_types = ALL_RECORD_TYPES

    result = DNSResult(domain=domain, nameserver=nameserver)

    try:
        name = parse_name(domain)
        resolver = create_resolver(nameserver, timeout)
    except dns.exception.DNSException as e:
        # Nothing can be sent, whatever the record type
        result.errors.append(error_text(e))
        result.failed_types.extend(record_types)
        return result

    start_time = time.perf_counter()

    # Create all tasks upfront
    tasks = [query_record_type(name, rt, resolver) for rt in record_types]

    # Execute all concurrently
    query_results = await asyncio.gather(*tasks, return_exceptions=True)

    # Process results
    for record_type, query_result in zip(record_types, query_results, strict=True):
        if isinstance(query_result, dns.resolver.NXDOMAIN):
            # About the name, so report it once and not per record type
            error = error_text(query_result)
            if error not in result.errors:
                result.errors.append(error)
        elif isinstance(query_result, BaseException):
            result.failed_types.append(record_type)
            result.errors.append(f"{record_type}: {query_result}")
        else:
            result.records.extend(query_result)

    result.query_time_ms = (time.perf_counter() - start_time) * 1000

    return result
```

**Why `return_exceptions=True`?**

With this flag, exceptions are returned as values, allowing partial results. Without it, `asyncio.gather()` raises the first exception as soon as it occurs. The other tasks are not canceled. They keep running unattended, and whatever they return or raise is lost. If you want them to stop, you have to cancel them yourself, or use `asyncio.TaskGroup`, which does it for you.

**Timing measurement:**
`time.perf_counter()` provides high-resolution timing. The difference is multiplied by 1000 to get milliseconds. The `batch` command measures the whole run in the same way, because the times of lookups that overlap cannot be added up.

### From Typed Text to a Name (`parse_name()` in `resolver.py`)
```python
def parse_name(domain: str) -> dns.name.Name:
    try:
        return dns.name.from_text(domain, idna_codec=dns.name.IDNA_2008_Practical)
    except dns.name.IDNAException:
        if IDNA_2003_REPLACED.isdisjoint(domain):
            with suppress(dns.exception.DNSException):
                return dns.name.from_text(domain, idna_codec=dns.name.IDNA_2003_Practical)
        raise
```

This step decides which domain is asked, because letters outside ASCII have to be encoded first. `01-CONCEPTS.md` explains the two versions of IDNA and why the tool uses the one from 2008.

That version rejects emoji, but domains with emoji exist, so for those the function falls back to IDNA 2003. This is safe only if the name has none of the characters in `IDNA_2003_REPLACED`: `ß` and its capital form, the Greek final `ς`, two invisible joiners, and a Mongolian hyphen. IDNA 2003 replaces or drops them, and the result is somebody else's domain. For such a name, and for one that both versions reject, the function raises the first exception. Its message names the character that is in the way.

Both calls name their codec on purpose. The default of dnspython depends on whether the `idna` package is installed.

### Reverse DNS Lookup (`reverse_lookup()` in `resolver.py`)
```python
async def reverse_lookup(
    ip_address: str,
    nameserver: str | None = None,
    timeout: float = 5.0,
) -> DNSResult:
    result = DNSResult(domain=ip_address, nameserver=nameserver)

    start_time = time.perf_counter()

    try:
        # Handles both IPv4 and IPv6
        name = dns.reversename.from_address(ip_address)
        resolver = create_resolver(nameserver, timeout)

        # A missing name and a missing record are the same answer here
        with suppress(dns.resolver.NXDOMAIN):
            result.records = await query_record_type(name, RecordType.PTR, resolver)
        if not result.records:
            result.errors.append("No PTR record found")
    except dns.exception.DNSException as e:
        result.errors.append(error_text(e))

    result.query_time_ms = (time.perf_counter() - start_time) * 1000

    return result
```

**PTR record details:**
Reverse DNS uses special `.in-addr.arpa` (IPv4) or `.ip6.arpa` (IPv6) zones. For IP `192.0.2.1`, the query is for `1.2.0.192.in-addr.arpa` (reversed octets).

`dns.reversename.from_address()` does this conversion. What is left is a query for a single record type, so `query_record_type()` can do the rest.

**Error text:**
dnspython's messages are good enough to show, and most of them name the server and what went wrong. `error_text()` changes two of them. When the system has no DNS server configured, dnspython only says "no nameservers", so "No system DNS server is configured" is put in front of that. And when a CNAME leads to a name that does not exist, dnspython names the alias. The error should name the target, because the alias is still there.

## DNS Trace Implementation

The trace function (`trace_dns()` in `resolver.py`) is the most complex. It implements iterative resolution, querying each layer of the DNS hierarchy. `02-ARCHITECTURE.md` explains the rules it follows. This section walks through the code.

### Initialization
```python
result = TraceResult(domain=domain)

try:
    name = parse_name(domain)
    rdtype = dns.rdatatype.from_text(record_type)
except (dns.exception.DNSException, ValueError) as e:
    result.error = str(e)
    return result

traced_names = {name}
zone = dns.name.root
servers = list(ROOT_SERVERS)
```

**Why hardcode root servers?**
Bootstrapping problem. To resolve `a.root-servers.net`, you need a working DNS resolver. These IPs are essentially the "root of trust" for DNS.

### Main Query Loop
```python
while servers:
    if len(result.hops) == MAX_TRACE_HOPS:
        result.error = f"Gave up after asking {MAX_TRACE_HOPS} servers"
        return result

    server, address = servers.pop(0)
    hop = TraceHop(zone=name_text(zone), server=server, server_ip=address, response="")
    result.hops.append(hop)

    try:
        hop.server_ip = address or dns.resolver.resolve(server, "A")[0].address
        response = query_server(name, rdtype, hop.server_ip)
        rcode = response.rcode()
        if rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            hop.response = dns.rcode.to_text(rcode)
            continue
        chain = response.resolve_chaining()
    except (dns.exception.DNSException, OSError, EOFError) as e:
        hop.response = error_text(e)
        continue
```

The hop is recorded before anything is sent. If the server is dead, refuses, or has a name that does not resolve, the hop keeps the reason and `continue` moves on to the next server. A nameserver is only looked up when its turn comes, because a zone can list ten of them and the first one usually answers.

When the list runs out, the loop ends and the trace reports that no nameserver of the zone was usable.

`query_server()` uses low-level dnspython APIs:
- `dns.message.make_query()`: Build DNS query packet
- `dns.query.udp_with_fallback()`: Send it via UDP, and again via TCP if the reply was truncated

Unlike high-level `resolver.resolve()`, this gives full control over which server to query.

### Who Is Answering?
```python
hop.is_authoritative = bool(response.flags & dns.flags.AA)
note = "" if hop.is_authoritative else " (not authoritative)"
```

An answer section alone proves nothing. A cache fills it in too, and so does a network that redirects your DNS traffic to its own resolver. Only the AA bit says that the reply comes from the zone's own data. When it is missing, the hop says so and the command prints a warning in place of "Resolution complete".

The bit is a claim, not a proof. Anyone who can answer in place of the server can also set it, and only DNSSEC can rule that out.

### Following a CNAME
```python
alias = find_alias(chain, zone)
if alias is not None:
    hop.response = f"CNAME: {name_text(alias)}{note}"
    if alias in traced_names:
        result.error = f"CNAME loop: {name_text(alias)} leads back to itself"
        return result
    traced_names.add(alias)
    name, zone, servers = alias, dns.name.root, list(ROOT_SERVERS)
    continue
```

A site behind a CDN often answers with a CNAME into the CDN's zone. That is a hostname and not an address, so the trace is not finished. It resets its three variables and walks from the root again with the new name.

dnspython's `resolve_chaining()` follows a CNAME within one reply. `find_alias()` then checks whether the reply was entitled to answer for the target:
```python
for link in chain.cnames:
    target: dns.name.Name = link[0].target
    if not target.is_subdomain(zone):
        return target

return chain.canonical_name if chain.cnames and chain.answer is None else None
```

If `www.example.com` points to `example.com` and the reply holds that address too, there is nothing left to follow. If it points to another zone, only that zone's servers can say what the address is.

### Handling Answers
```python
answer = find_answer(response, chain.canonical_name, rdtype)
if answer is not None:
    result.final_answer = str(answer[0])
    hop.response = f"{record_type}: {result.final_answer}{note}"
    return result

soa = find_soa(response)
if soa is not None and not (soa.name.is_subdomain(zone)
                            and name.is_subdomain(soa.name)):
    hop.response = f"Lame: answers for zone '{name_text(soa.name)}'"
    continue

if rcode == dns.rcode.NXDOMAIN:
    hop.response = f"NXDOMAIN{note}"
    result.error = f"{name_text(name)} does not exist (NXDOMAIN)"
    return result

if soa is not None or (hop.is_authoritative and not response.authority):
    hop.response = f"No {record_type} record{note}"
    result.error = f"{name_text(name)} exists but has no {record_type} record"
    return result
```

A server can answer in three ways: here are the records, the name does not exist, or the name exists without this record type. The last one has no return code of its own. The SOA record in the authority section gives it away, and some servers send an entirely empty reply instead.

Before one of the two denials ends the trace, the SOA record has to show that the server knows this zone. Its owner must be the current zone or a zone below it, and the name must be in there. `is_subdomain()` is also true for two equal names, so both cases need only one check. A denial without an SOA record offers nothing to check and is believed.

### Following Referrals
```python
referral = find_referral(response, name, zone)
if referral is None:
    hop.response = "Lame: no answer and no usable referral"
    continue

hop.response = f"Referred to {name_text(referral.name)} servers"
zone, servers = referral.name, referral_servers(response, referral)
```

The `authority` section contains NS records pointing to the next layer in the hierarchy. `find_referral()` only accepts them if they lead closer to the name, so every referral makes progress and the loop has to end.

### Resolving Glue Records (`referral_servers()`)
```python
servers: list[NameServer] = []
for rdata in referral:
    glue = response.get_rrset(
        response.additional,
        rdata.target,
        dns.rdataclass.IN,
        dns.rdatatype.A,
    )
    servers.append((name_text(rdata.target), glue[0].address if glue else None))

return sorted(servers, key=lambda server: server[1] is None)
```

`False` sorts before `True`, so servers that came with an address are asked first.

The lookup names the class (`IN`, for internet) as well as the type. A server can put anything into the additional section, and an A record of another class does not hold an IP address.

**Glue records solve circular dependency:**
If querying `example.com` and the NS records point to `ns1.example.com`, you'd need to resolve `ns1.example.com` to get its IP. But to resolve that, you need to query... the same NS server. Glue records provide the IP directly.

## CLI Command Implementation

### Argument Parsing (`parse_record_types()` in `cli.py`)
```python
def parse_record_types(types_str: str) -> list[RecordType]:
    if types_str.upper() == "ALL":
        return list(ALL_RECORD_TYPES)

    names = [name.strip() for name in types_str.upper().split(",")]
    types = [RecordType(name) for name in names if name in RecordType]

    if not types:
        raise typer.BadParameter(
            f"{types_str!r} has no supported record type. Use ALL or any of {', '.join(RecordType)}.",
            param_hint="--type",
        )

    for name in names:
        if name not in RecordType:
            print_warning(f"Unknown record type '{name}', skipping")

    return types
```

This handles user input like `"A,MX,NS"` or `"all"`. An unknown type in a longer list generates a warning and is skipped. If no type is left, the command stops with exit code 2 before it sends anything. Falling back to a default would answer a question nobody asked.

`trace` has a check of its own, `trace_type_callback()`. A trace shows whatever record it finds as text and needs no code per type, so it accepts every type that DNS has and not only the ones in `RecordType`. `is_record_type()` in `resolver.py` asks dnspython, which knows them all.

### Checking the Server (`server_callback()` in `cli.py`)
```python
def server_callback(value: str | None) -> str | None:
    if value is not None:
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise typer.BadParameter(f"{value!r} is not an IP address") from None

    return value
```

`query`, `reverse`, and `batch` declare their `--server` option with `callback=server_callback`. Typer calls it while it reads the command line, so `--server dns.google` ends with a clear message and exit code 2 before anything is sent.

`if value is not None` is not the same as `if value`. A script that runs `--server "$DNS"` with an empty variable passes an empty string. That is an error too. Asking the system's own server instead would answer from a place the user did not choose.

### Progress Indicators
```python
with error_console.status(plain(f"Querying {domain}...")):
    result = asyncio.run(lookup(domain, record_types, server, timeout))
```

`status()` shows a spinner until the block ends and then removes it. It runs on `error_console`, so it never ends up in a file or pipe that collects the results. The `plain()` around the message matters: a spinner reads markup in a plain string even when the console has it turned off.

### Reading the Domain List (`read_domains()` in `cli.py`)
```python
def read_domains(file: Path) -> list[str]:
    try:
        text = file.read_text(encoding="utf-8-sig")
    except OSError as e:
        fail(f"Cannot read {file}: {e.strerror}")
    except UnicodeDecodeError as e:
        line_number = e.object.count(b"\n", 0, e.start) + 1
        fail(f"Cannot read {file}: line {line_number} is not valid UTF-8")

    lines = [line.strip() for line in text.split("\n")]
    return [line for line in lines if line and not line.startswith("#")]
```

Simple file format:
- One domain per line, in UTF-8
- `#` for comments
- Empty lines ignored

`splitlines()` looks like the obvious way to do this, but it also splits at a form feed and at some rare Unicode characters. The rest of a comment that contains one would then be looked up as a domain. Splitting at `"\n"` is enough, because `read_text()` has already turned Windows line endings into it.

Before Python 3.15, a file opened without an encoding is read with the one of the system, so the same list could work on one machine and fail on the next. `utf-8-sig` is UTF-8 that also skips the invisible mark some Windows editors put at the start of a file. With plain `utf-8` that mark would become part of the first line.

`fail()` prints the message to stderr and exits with 1. A missing file, a folder, and a file without read permission are all an `OSError`, and `strerror` holds the reason in words. Typer has a permission check of its own that would end with exit code 2, so `batch()` turns it off with `readable=False`. It does the same for `--output`, a file that never has to be readable.

A file without domains is not an error. `--json` prints an empty array and `--output` writes one, so a script never reads the results of an earlier run by accident.

**Security note:** The file is untrusted input. A line that is not a valid name becomes an error for that one entry, and names are printed as plain text, so a strange line cannot break the output of the others.

### Saving the Results (`check_output()` and `save_results()` in `cli.py`)
```python
def check_output(path: Path) -> None:
    try:
        path.stat()
        is_usable = not path.is_dir() and os.access(path, os.W_OK)
    except FileNotFoundError:
        # A new file: what counts is the folder
        is_usable = os.access(path.parent, os.W_OK)
    except OSError as e:
        fail(f"Cannot write {path}: {e.strerror}")

    if not is_usable:
        fail(f"Cannot write {path}: it has to be a writable file in an existing folder")


def save_results(results: list[DNSResult], path: Path) -> None:
    payload = results_to_json(results)
    try:
        path.write_text(payload, encoding="utf-8")
    except OSError as e:
        print_json(payload)
        fail(f"Cannot write {path}: {e.strerror}")
    # ... print where the results were saved ...
```

A batch can take minutes, and a typo in `--output` should not cost you all of it. `batch()` calls `check_output()` before the first lookup and `save_results()` after the last one.

`path.exists()` would be shorter than `path.stat()`, but it does not tell a file that is missing from one that cannot be reached. In a folder that you may not search, Python 3.13 raises a `PermissionError` from it and Python 3.14 returns `False`. `stat()` raises the same errors in both versions. Everything other than "not found" means that the path is unusable, for example because the name is too long, and `strerror` says why.

The check cannot promise anything, because the disk can fill up in the meantime. So `save_results()` handles the error again. By then the results exist, and it prints them instead of throwing them away.

### Batch Results and Exit Code (`batch()` in `cli.py`)
```python
start_time = time.perf_counter()
with error_console.status(plain(f"Querying {len(domains)} domains...")):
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
```

`--output` and `--json` are independent, so both can be used at once. The exit code is set last. A failed domain makes the command exit with 1, but every result has already been printed or saved.

## Output Formatting Implementation

### Table Generation (`print_results_table()` in `output.py`)
```python
def print_results_table(result: DNSResult) -> None:
    if not result.records:
        # A failed lookup is not proof that there are no records
        if not result.errors:
            console.print(
                Panel(
                    plain(f"No records found for {result.domain}", "yellow"),
                    title="[yellow]Warning[/yellow]",
                    border_style="yellow",
                    expand=False,
                )
            )
        return

    table = Table(
        title="DNS Records",
        title_style="bold italic",
        box=box.ROUNDED,
        border_style="blue",
        row_styles=["", "dim"],  # Alternate row shading
        show_header=True,
        header_style="bold cyan",
    )

    table.add_column("Type", width=8, no_wrap=True)
    table.add_column("Value", style="green", min_width=30, overflow="fold")
    table.add_column("TTL", justify="right", style="dim", width=8)

    for record in result.records:
        color = get_record_color(record.record_type)
        value = plain(record.value)

        # Add priority annotation for MX records
        if record.priority is not None:
            value.append(f" (priority: {record.priority})", style="dim")

        table.add_row(
            Text(record.record_type, style=color),
            value,
            format_ttl(record.ttl),
        )

    console.print(table)
```

**Styles without markup:**
A TXT record can contain anything, including `[/]`. Building the cell as `f"{value} [dim]...[/dim]"` would let the record write its own markup. `plain()` returns a `Text` object, which keeps the words and the styles apart, so the value is only ever text.

**Rich formatting features:**
- `box=box.ROUNDED`: Rounded corners
- `row_styles=["", "dim"]`: Alternating row colors for readability
- `min_width=30`: Prevents column from being too narrow
- `overflow="fold"`: Continues a long value on the next line. By default Rich cuts a word that does not fit, and a DKIM key is one word of several hundred characters
- `justify="right"`: Right-align TTL column

### Visible Control Characters (`escape_controls()` and `plain()` in `output.py`)
```python
def escape_controls(text: str) -> str:
    shown = ""
    for char in text.replace("\r\n", "\n"):
        is_control = unicodedata.category(char).startswith(CONTROL_CATEGORY)
        if is_control and char not in LAYOUT_CHARACTERS:
            char = char.encode("unicode_escape").decode()
        shown += char

    return shown


def plain(value: str, style: str = "") -> Text:
    return Text(escape_controls(value), style=style)
```

Unicode sorts every character into a category. Those that start with `C` have no visible form of their own: control characters such as `ESC`, but also format characters such as the right-to-left override, which makes some terminals show the text after it backwards. Python's `unicode_escape` codec writes them the way you would type them in a string, for example `\x1b` and `\u202e`. Tabs and line breaks stay, because a WHOIS reply is a text with several lines.

The text is escaped at the last moment, when it is printed. `WhoisResult` and the JSON keep what the server really sent.

### Tree Visualization (`print_trace_result()` and `get_zone_label()` in `output.py`)
```python
def get_zone_label(zone: str) -> str:
    if zone == ".":
        return "[.] Root"

    level = "Authoritative" if "." in zone else "TLD"
    return f"[{zone}.] {level}"
```

The label is printed with `plain()`, so its square brackets are only brackets. As markup, `[example.com.]` would be read as a style tag and disappear from the output.

```python
for zone, hops in groupby(result.hops, key=lambda hop: hop.zone):
    zone_node = tree.add(plain(get_zone_label(zone), "bold yellow"))

    for hop in hops:
        # Add server under zone
        server_style = "green" if hop.is_authoritative else "cyan"
        server_line = fixed_label(f"[{server_style}]:arrow_right:[/] ")
        server_line.append_text(plain(hop.server, server_style))
        server_line.append_text(plain(f" ({hop.server_ip or 'no address'})", "dim"))

        # Add response under server
        zone_node.add(server_line).add(plain(hop.response, "dim"))
```

**Zone grouping:**
Multiple hops can query the same zone (trying different servers). `groupby()` puts neighbors with the same zone under one node. It does not merge zones that come up again later, so a trace that follows a CNAME shows its second walk from the root separately.

The tree is printed even when the trace failed. The servers that were asked, and what each of them said, are what you need to find the broken one.

### JSON Serialization (`results_to_json()` in `output.py`)
```python
def results_to_json(results: list[DNSResult] | DNSResult) -> str:
    if isinstance(results, DNSResult):
        return json.dumps(result_to_dict(results), indent=2)

    return json.dumps([result_to_dict(result) for result in results], indent=2)
```

`result_to_dict()` picks the fields of one result: the domain, its records, the errors, the time, and the nameserver.

**Single vs batch output:**
`query` prints one object, `{ domain, records, ... }`, and `batch` prints an array, `[{ domain, records, ... }, ...]`. What decides is the type of the argument and not the number of results. A batch of one domain is still an array of one element. If its shape depended on the length of the list, a script that loops over the results would work for months and break on the day the list has a single line.

## WHOIS Implementation

### WHOIS Lookup (`lookup_whois()` in `whois_lookup.py`)
```python
def lookup_whois(domain: str) -> WhoisResult:
    result = WhoisResult(domain=domain)

    try:
        w = whois.whois(whois_name(domain))

        # Check if domain exists
        if w.domain_name is None:
            result.error = "Domain not found or WHOIS data unavailable"
            if w.text.startswith(CONNECTION_ERROR):
                result.error = w.text
            return result

        # A missing field is None (not all are present for all domains)
        result.registrar = w.registrar
        result.creation_date = w.creation_date
        result.expiration_date = w.expiration_date
        result.updated_date = w.updated_date

        # Handle status field (can be string or list)
        status = w.status or []
        result.status = [status] if isinstance(status, str) else unique_statuses(status)

        # ... name servers, handled the same way ...

        if not w.domain.endswith(HIDDEN_REGISTRANT_TLD):
            result.registrant = first_value(w, *REGISTRANT_FIELDS)
        if not w.domain.endswith(MISREAD_COUNTRY_TLDS):
            result.registrant_country = first_value(w, *COUNTRY_FIELDS)
        result.dnssec = first_value(w, "dnssec")
```

**A server that cannot be reached:**
A script must be able to tell a domain that is free from a port that is blocked. `python-whois` does not make this easy. When a connection fails, it returns the text "Socket not responding: ..." as if a server had sent it. `lookup_whois()` recognizes that text by `CONNECTION_ERROR` and reports it as the error.

The library can raise an exception instead (`ignore_socket_errors=False`), which looks cleaner but loses data. For a `.com` domain it asks two servers, first the registry's and then the registrar's. If only the second one is down, the exception discards everything the first one has said.

**WHOIS data inconsistency:**
The WHOIS protocol does not say what a reply looks like, so `python-whois` has a parser for each registry, and those parsers do not agree on field names. The organization behind a domain is `org` for `.com`, `registrant_organization` for `.us`, and `organization` for `.in`. A `.nz` domain only has `name`. `REGISTRANT_FIELDS` lists every name in use, and `first_value()` returns the first one that holds something:
```python
def first_value(entry: dict[str, Any], *names: str) -> str | None:
    for name in names:
        value = entry.get(name)
        if isinstance(value, list):
            value = value[0]
        if value:
            return str(value)

    return None
```

**Several values for one field:**
The library collects every line that matches. A `.at` reply describes the registrant and the technical contact in the same format, so the organization becomes a list of two. The registrant comes first, and joining the values would name the hosting company as an owner of the domain.

**A field can also mean something else:**
DNS Belgium does not publish who registered a `.be` domain. The library still fills `name` and `org` from that reply, with the registrar and its technical contact. Showing one of them as the registrant would be worse than showing nothing, so `.be` is skipped.

The country has the same problem under three other endings. The library's pattern for `.hk` finds the last country in the reply, which belongs to the technical contact. For `.uk` and `.tw` it counts lines, so a registrant with a shorter entry than expected gets the next heading as the country. `MISREAD_COUNTRY_TLDS` lists these endings, and no country is shown for them.

**Status field complexity:**
Some registries return a single status string, others return a list. Normalize to always use a list.

For a `.com` domain the library also joins two replies, one from the registry and one from the registrar. Both report the same statuses, but each links to its own page about them:
```
clientTransferProhibited https://icann.org/epp#clientTransferProhibited
clientTransferProhibited (https://www.icann.org/epp#clientTransferProhibited)
```

`unique_statuses()` compares the text without the link and keeps the first of each. Comparing only the first word would be shorter, and wrong. The `.cz` registry writes a status as a sentence, and "The domain is administratively kept out of zone" and "The domain isn't generated in the zone" are two different things.

**International names (`whois_name()`):**
`python-whois` encodes names itself, by IDNA 2003, and would look up `fass.de` for `faß.de`. `whois_name()` encodes such a label before the library sees it:
```python
labels = domain.split(".")
for i, label in enumerate(labels):
    if IDNA_2003_REPLACED.intersection(label):
        labels[i] = name_text(parse_name(label))

return ".".join(labels)
```

It leaves every other label alone, because the library needs them as they were typed. It looks for the end of the name in a list of public suffixes, and that list holds `公司.cn` in Chinese. If all labels were encoded, the library would not recognize the suffix and would ask about `公司.cn` itself and not about the domain below it.

### Date Formatting (`format_date()` in `whois_lookup.py`)
```python
def format_date(dt: datetime | list | None) -> str | Text:
    # Some registries return lists of datetimes
    if isinstance(dt, list):
        dt = dt[0] if dt else None

    if dt is None:
        return Text("-", style="dim")

    if isinstance(dt, datetime):
        return dt.strftime("%Y-%m-%d")

    return str(dt)
```

**Why list of datetimes?**
Some WHOIS servers include timezone-normalized versions. We take the first.

## Testing Implementation

### The Fake Network (`fake_network.py` and `conftest.py` in `tests/`)

A test that queries the real internet can fail because of your code or because of the Wi-Fi. A test that passes in both cases, because it only checks that something came back, tests nothing. This suite needs no network at all. It replaces the four dnspython functions that open sockets and keeps everything above them real:
```python
@pytest.fixture(autouse=True)
def network(monkeypatch: pytest.MonkeyPatch) -> FakeNetwork:
    fake = FakeNetwork()
    monkeypatch.setattr(dns.query, "udp", fake.udp)
    monkeypatch.setattr(dns.query, "tcp", fake.tcp)
    monkeypatch.setattr(dns.asyncquery, "udp", fake.async_udp)
    monkeypatch.setattr(dns.asyncquery, "tcp", fake.async_tcp)
    # ... read fake.resolv_conf in place of /etc/resolv.conf ...
    return fake
```

`autouse=True` applies this to every test, so no test can reach the internet by accident. A query to an address without a server times out. `network.resolv_conf` names `SYSTEM_RESOLVER` as the DNS server of the system, and a test can replace that text to see what happens on a machine without one.

A test decides which server sits at which address:
```python
network.servers[SYSTEM_RESOLVER] = answers("example.com. 300 IN A 203.0.113.10")
network.servers["192.0.2.1"] = delegates({"shop.test.": {"ns1.shop.test.": "192.0.2.11"}})
network.servers["192.0.2.11"] = replies(rcode=dns.rcode.REFUSED)
```

- `answers()`: A server with its own records
- `delegates()`: A server that refers each zone to the nameservers of that zone
- `replies()`: A server that always sends the same reply, for example a SERVFAIL or a forged answer

Every reply is encoded and decoded again on the way, so a reply over 512 bytes really arrives truncated.

WHOIS works the same way. The `whois_replies` fixture supplies the raw text of a reply, and the real `python-whois` parser reads it.

### Testing Async Functions (`TestLookup` in `test_resolver.py`)
```python
class TestLookup:
    async def test_lookup_returns_the_alias_target(self, network: FakeNetwork) -> None:
        network.servers[SYSTEM_RESOLVER] = answers(RECORDS)
        result = await lookup("www.example.com", [RecordType.CNAME])
        assert result.records == [DNSRecord(RecordType.CNAME, "example.com", 300)]
```

The `pytest-asyncio` plugin handles event loop management. `asyncio_mode = "auto"` in `pyproject.toml` lets it run every async test without a decorator.

The assertion compares the whole record. Checking `result.domain` would prove nothing, because `lookup()` only copies it from its argument.

### Testing Error Conditions (`TestLookup` in `test_resolver.py`)
```python
@pytest.mark.parametrize("timeout", [0.01, 0, -1])
async def test_timeout_is_an_error(self, timeout: float) -> None:
    result = await lookup("example.com", [RecordType.A], timeout=timeout)
    assert result.records == []
    assert len(result.errors) == 1
    assert "lifetime expired" in result.errors[0]
```

No server is scripted here, so the query gets no reply. Failures are what a fake network is best at. You cannot ask a real root server to go down, but `del network.servers["198.41.0.4"]` does it in one line.

### Testing the Commands (`test_cli.py`)
```python
def test_query(self, run: Run) -> None:
    result = run("query", "example.com", "--type", "TXT", "--json")
    assert json.loads(result.stdout)["records"][0]["value"] == f'"{LONG_TXT}"'
```

The `run` fixture uses Typer's `CliRunner`, which captures stdout, stderr, and the exit code. The test parses the JSON because searching the text is not enough: JSON that was broken by a line wrap still contains every word.

## Common Implementation Patterns

### Pattern 1: Exceptions to Results
```python
try:
    # Operation that might fail
    answers = await resolver.resolve(domain, record_type)
    # Process answers
except ExpectedException:
    # Convert to empty result
    return []
except UnexpectedException as e:
    # Log to errors list
    result.errors.append(str(e))
```

This keeps the API clean (no exceptions for expected failures) while preserving error information. Keep the first list short. An exception only belongs there if an empty result is a true statement, and after a timeout it is not.

### Pattern 2: Check the Value, Not the Attribute
```python
result.registrant = first_value(w, *REGISTRANT_FIELDS)
```

WHOIS responses vary, so many fields are missing. `hasattr()` looks like the right check and is not: `python-whois` returns a dictionary that also answers to attribute access, and it answers `None` for a field it does not have. `hasattr(w, "anything")` is always true. In a chain like `if hasattr(w, "org"): ... elif hasattr(w, "name"): ...` the second branch never runs, even when `w.org` is `None`.

### Pattern 3: Type Narrowing with isinstance
```python
if isinstance(query_result, BaseException):
    result.errors.append(f"{record_type}: {query_result}")
else:
    result.records.extend(query_result)
```

`asyncio.gather(return_exceptions=True)` returns exceptions as values. Use `isinstance()` to distinguish.

### Pattern 4: Rich Formatting Delegation
```python
# Never mix business logic and formatting
# BAD:
def lookup(...):
    print(f"Querying {domain}")
    result = resolve(domain)
    print_table(result)
    return result

# GOOD:
def lookup(...):
    return resolve(domain)

# Caller handles formatting
result = lookup(domain)
print_table(result)
```

Keeps resolver reusable in non-CLI contexts.

## Performance Optimizations

### Concurrent Queries (`lookup()` in `resolver.py`)

Sequential queries: `7 types × 50ms = 350ms`
Concurrent queries: `max(50ms) = 50ms`

7x speedup for multi-type queries.

### Batch Concurrency (`batch_lookup()` in `resolver.py`)
```python
queries_per_domain = max(1, len(record_types))
slots = asyncio.Semaphore(max(1, MAX_CONCURRENT_QUERIES // queries_per_domain))

async def lookup_in_turn(domain: str) -> DNSResult:
    async with slots:
        return await lookup(domain, record_types, nameserver, timeout)

tasks = [lookup_in_turn(domain) for domain in domains]
return await asyncio.gather(*tasks)
```

For 100 domains with three record types each and 50ms latency:
- Sequential: `100 × 50ms = 5000ms`
- Concurrent: about `300ms`. 33 domains run at a time, so this takes four rounds of 50ms plus the work around them

About 17x speedup.

**Why a limit?** `asyncio.gather()` starts everything at once. Each query needs a socket, and past the limit of the operating system no more can be opened. The semaphore counts domains, but the limit is about queries, so the number of slots depends on how many record types each domain needs.

The semaphore sits around `lookup()` and not inside it. That way the time spent waiting for a slot does not count toward `query_time_ms`.

The price is paid on lists full of dead domains. A lookup that times out keeps its slot for about twice the `--timeout` value.

### No Cache of Its Own

The tool sends its queries again on every run. This means:
- **Slower**: Nothing from an earlier run is reused
- **No stale data of its own**: You see what the server says now
- **Higher load**: More packets to DNS servers

What the server says can still be old. `query`, `reverse`, and `batch` ask a resolver with the RD (Recursion Desired) bit set, and a resolver may answer from its cache until the TTL runs out. `trace` leaves the bit out and asks the zone's own servers. Use it when you need to know what a zone publishes right now.

Next, see `04-CHALLENGES.md` for ways to extend this project.
