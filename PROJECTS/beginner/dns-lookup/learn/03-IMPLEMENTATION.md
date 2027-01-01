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
class BrowserCodec(dns.name.IDNA2008Codec):
    def __init__(self) -> None:
        super().__init__(uts_46=True, allow_pure_ascii=True)

    def encode(self, label: str) -> bytes:
        with suppress(dns.name.IDNAException):
            return super().encode(label)

        try:
            return encode_as_typed(label)
        except idna.IDNAError as e:
            raise dns.name.IDNAException(idna_exception=e) from e


def parse_name(domain: str) -> dns.name.Name:
    if not domain.isascii() and has_escaped_byte(domain):
        raise dns.name.BadEscape

    text = rf"\{domain}" if domain == ZONE_SIGN else domain
    return dns.name.from_text(text, idna_codec=BrowserCodec())
```

This step decides which domain is asked, because letters outside ASCII have to be encoded first. `01-CONCEPTS.md` explains the two versions of IDNA and why the tool uses the one from 2008. dnspython splits the name at its dots and hands each part, a label, to the codec. So a name can have an emoji in one label and a `ß` in the next, and both come out right.

`allow_pure_ascii` leaves a label without other letters alone. Names such as `_dmarc.example.com` need that, because IDNA has no underscore.

`from_text()` reads a name as it is written in a zone file. A single `@` (`ZONE_SIGN`) stands for the zone itself there, and without a zone it would be the root. A list for `batch` that comes out of a zone file can have a line with nothing else, and the table would show the records of the root for it. The backslash takes the special meaning away. It also starts an escape code: `\032` is a space, and `\.` a dot inside a label. That stays as it is, because the output shows such names in the same way, and you can paste them back in.

A code above `\127` is a byte that is no ASCII character. dnspython reads `\252` as this byte in a name that is all ASCII. If any other label has to be encoded, it takes the same code for the letter `ü`, and `b\252cher` would turn into `xn--bcher-kva`. `has_escaped_byte()` finds such a code, and the name is refused.

**A label that IDNA 2008 rejects** gets a second chance:
```python
def is_kept(char: str) -> bool:
    sent = idna.uts46_remap(char, std3_rules=False)
    return not sent or sent.lower() == char.lower()


def encode_as_typed(label: str) -> bytes:
    sent = idna.uts46_remap(label, std3_rules=False)
    if sent.isascii() or not all(map(is_kept, label)):
        raise idna.IDNAError(f"{label!r} would turn into {sent!r}")

    if sent.startswith(ENCODED_PREFIX):
        raise idna.IDNAError(
            f"{label!r} starts with {ENCODED_PREFIX} and is not encoded"
        )

    if not JOINERS.isdisjoint(sent):
        raise idna.IDNAError(f"{label!r} has an invisible character in it")

    idna.check_initial_combiner(sent)
    if any(unicodedata.bidirectional(char) in RIGHT_TO_LEFT for char in sent):
        idna.check_bidi(sent)

    return ENCODED_PREFIX.encode() + sent.encode("punycode")
```

`uts46_remap()` does to a label what a browser does to it. If that changes nothing, the label is safe to send, whatever signs are in it. `is_kept()` allows for two changes. A capital letter becomes a small one. And some characters have no form of their own and are left out, such as the one that phones put behind an emoji to have it drawn in color.

The other checks are those of a browser too. A label that starts with `xn--` is one that has already been encoded, so it consists of ASCII characters. If it has an `ü` in it as well, as in `xn--bücher-kva`, encoding it once more would lead to a name that nobody meant. A joiner is an invisible character that a few scripts need. In any other place it only makes a second name that looks like the first. An accent that is drawn on the letter before it must not come first. And where a script runs from right to left, a label that mixes both directions can be shown in another order than the one it is sent in.

The obvious shortcut is a list of the characters that must not be in such a label. It is never complete. Unicode has more than 150,000 characters and gets new ones almost every year, so the function asks what happens to the label and not what is in it.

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

It also says nothing about what is in the reply. A server that was set up for another zone sets the bit too, and so may one that only refers to other servers. Neither of them has the answer, so further down the hop loses the mark again.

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
    hop.is_authoritative = False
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
hop.is_authoritative = False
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
    if types_str.strip().upper() == "ALL":
        return list(ALL_RECORD_TYPES)

    names = dict.fromkeys(name.strip() for name in types_str.upper().split(","))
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

`dict.fromkeys()` drops a type that is named twice and keeps the order of the others, which a set would not. With `"A,A"`, the tool would otherwise send the question twice and count each record twice.

`trace` has a check of its own, `trace_type_callback()`. A trace shows whatever record it finds as text and needs no code per type, so it accepts every type that DNS has and not only the ones in `RecordType`. `is_record_type()` in `resolver.py` asks dnspython, which knows them all.

### Cleaning a Pasted Name (`target_callback()` in `cli.py`)
```python
def target_callback(value: str) -> str:
    target = value.strip()
    if not target:
        raise typer.BadParameter("it is empty")

    return target
```

A name that comes from a web page or a file often has white space around it, and a query can hold it. DNS would then be asked for a domain that ends with a space, and say that it does not exist. `strip()` also takes off the no-break space that web pages use, which looks like any other.

`query`, `reverse`, `trace`, and `whois` declare their argument with `callback=target_callback`. What is left may be nothing at all, for example because a script passes a variable that is empty. An empty name stands for the root of DNS. The root has records, so `query` would give the script an answer that has nothing to do with its question.

`batch` gets its names from a file. `read_domains()` strips each line and skips the empty ones.

### Checking the Server (`server_callback()` in `cli.py`)
```python
def server_callback(value: str | None) -> str | None:
    if value is None:
        return None

    server = value.strip()
    try:
        ipaddress.ip_address(server)
    except ValueError:
        raise typer.BadParameter(f"{value!r} is not an IP address") from None

    return server
```

`query`, `reverse`, and `batch` declare their `--server` option with `callback=server_callback`. Typer calls it while it reads the command line, so `--server dns.google` ends with a clear message and exit code 2 before anything is sent. A pasted address can have white space around it as well, so what the callback returns is the address without it. `trace_type_callback()` does the same for the type of a trace.

`if value is None` is not the same as `if not value`. A script that runs `--server "$DNS"` with an empty variable passes an empty string. That is an error too. Asking the system's own server instead would answer from a place the user did not choose.

### Progress Indicators
```python
with error_console.status(f"Querying {domain}..."):
    result = asyncio.run(lookup(domain, record_types, server, timeout))
```

`status()` shows a spinner until the block ends and then removes it. It runs on `error_console`, so it never ends up in a file or pipe that collects the results. The message holds whatever was typed. Rich would read markup in it even though the console has markup turned off, so `PlainConsole` in `output.py` replaces this method with one that makes text of the message first (see `02-ARCHITECTURE.md`).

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
                    title=fixed_label("[yellow]Warning[/yellow]"),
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

The title of the panel goes through `fixed_label()`, which reads markup on purpose. Rich would read the markup of a plain string there as well, whatever the console says. A title with a name in it would therefore have to go through `plain()`.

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
def get_zone_label(zone: str, has_answered: bool) -> str:
    if zone == ".":
        return "[.] Root"
    if "." not in zone:
        return f"[{zone}.] TLD"

    level = "Authoritative" if has_answered else "Zone"
    return f"[{zone}.] {level}"
```

The label is printed with `plain()`, so its square brackets are only brackets. As markup, `[example.com.]` would be read as a style tag and disappear from the output.

```python
for zone, group in groupby(result.hops, key=lambda hop: hop.zone):
    hops = list(group)
    label = get_zone_label(zone, hops[-1].is_authoritative)
    zone_node = tree.add(plain(label, "bold yellow"))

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

**Who is authoritative:**
A dot in the name of a zone says nothing about its place in the walk, because `co.uk` has one too. What counts is the last hop of the group. If its server had the answer, the walk was over in this zone. If it only referred to the next zone, or if no server of the zone was usable, the zone is just called a zone.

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

## RDAP Implementation

The `whois` command calls `lookup_registration()` in `rdap_lookup.py`. `01-CONCEPTS.md` explains what RDAP is and why it is asked before WHOIS. This section walks through the code.

### One Lookup, Two Services (`lookup_registration()` in `rdap_lookup.py`)
```python
def lookup_registration(domain: str) -> WhoisResult:
    problem = None

    try:
        host, address = typed_host(domain)
        registered, customer = registered_name(host)
        name = name_text(registered)
        result = lookup_rdap(name)
    except dns.exception.DNSException as e:
        # Not a valid name, or an IP address without one, so no registry is asked
        return WhoisResult(domain=domain, error=error_text(e))
    except RdapError as e:
        result, problem = None, str(e)

    if result is None:
        result = lookup_whois(name)
        if result is None:
            error = problem or f"No RDAP or WHOIS server is known for {name}"
            result = WhoisResult(domain=domain, error=error)
        elif result.error and problem:
            result.error = f"{problem}. WHOIS: {result.error}"

    notes = []
    if (address or customer) and not result.error:
        notes.append(f"This is the registration of {name}.")
    if address:
        notes.append(
            f"The host name of {address} is {name_text(host)}, "
            "and whoever runs the address chooses that name."
        )
    if customer and not result.error:
        notes.append(f"{name_text(customer)} can belong to somebody else.")
    if notes:
        result.warnings.append(" ".join(notes))

    result.domain = domain
    return result
```

`lookup_rdap()` can end in three ways, and only one of them is final:

| What happened | What comes back | Next step |
|---------------|-----------------|-----------|
| The server answered, even if it has no record of the domain | A `WhoisResult` | Done |
| IANA lists no server for the ending | `None` | Ask WHOIS |
| The server gave no usable answer | An `RdapError` with the reason | Ask WHOIS |

The reason is kept until WHOIS has had its turn. If WHOIS delivers, nobody needs to know that it took a second attempt. If it fails too, the user sees both reasons, because "429 Too Many Requests" and "Connection refused" call for different actions.

`lookup_whois()` returns `None` as well if no server is known. Only `lookup_registration()` knows how RDAP went before that, so it finds the words: the reason from RDAP if there is one, or else that neither service has a server for this ending.

What comes back can be the registration of somebody else. Both `my-site.pages.dev` and an IP address with that host name lead to the registration of `pages.dev`. Nothing else in the output says so, and that is what the notes at the end are for.

After an error there is no registration to explain, so only the host of an IP address is still named. The registry of `.io` says "Domain not found." and leaves out which domain it means. Whoever typed an address could not tell from that what was looked up.

### Reading What Was Typed (`typed_host()` in `whois_lookup.py`)
```python
URL_HOST = re.compile(r"(?:[^/?#]*://)?(?:[^/?#]*@)?(\[[^]]*]|[^/?#:]*)")

host = domain.lstrip(".").replace("\\", "/")
if not dns.inet.is_address(host) and (match := URL_HOST.match(host)):
    host = match[1].strip("[]")

if dns.inet.is_address(host):
    return dns.resolver.resolve_address(host)[0].target, host

return parse_name(host), None
```

People paste what they have, for example a link from a suspicious mail. `target_callback()` has already taken off the white space around it. A dot in front goes too, as in `.example.com`, which browsers show for a cookie that is valid for a domain and everything below it.

The pattern skips the scheme and a user name, and it stops at the first character that ends a host: a slash, a question mark, a hash, or the colon before a port. Neither of the skipped parts may contain a slash, a question mark, or a hash. Otherwise `example.com/?next=https://other.example/` would lead to the wrong domain.

A backslash ends the host as well, because browsers read it as a slash. Whoever writes such a mail can make use of that: `https://evil.example\@google.com/` looks like a link to Google, and it opens `evil.example`. So every backslash becomes a slash before the pattern is used. Without this step, everything in front of the `@` would count as a user name, and the tool would show the registration of `google.com`.

If you want to try this link, put it in single quotes. The tool then says that it knows no server for `evil.example`, because `.example` is not a real ending. Without the quotes, the shell drops the backslash, and the tool gets a link that does lead to Google.

An IPv6 address is full of colons, so an address is recognized before the pattern is used, and in a URL by its brackets. A registry for domains knows nothing about IP addresses. DNS does: the PTR record of `8.8.8.8` holds the name `dns.google`, and that is looked up like any other. The address is returned with it, because the output has to say where the name came from.

`urllib.parse.urlsplit()` can take a URL apart too. It finds no host in `example.com:443`, though, because it needs the `//` in front of it. And for the link with the backslash, it says `google.com`.

### The Registered Part of a Name (`registered_name()` in `whois_lookup.py`)
```python
registries, companies = public_suffixes()
has_customers = ".".join(labels) in companies
customer = None

for i in range(len(labels)):
    suffix = ".".join(labels[i:])
    if f"!{suffix}" in registries:
        return dns.name.Name(name.labels[i:]), customer

    rules = {suffix, ".".join([ANY_LABEL, *labels[i + 1:]])}
    below_suffix = dns.name.Name(name.labels[max(i - 1, 0):])
    if rules & registries:
        return below_suffix, customer
    if rules & companies and customer is None and not has_customers:
        customer = below_suffix
```

`python-whois` brings a copy of the Public Suffix List, and `public_suffixes()` splits it into its two parts: the endings of registries, and the domains of companies that have customers below them.

The loop drops one label after the other from the left until the rest is an ending: `www.bbc.co.uk`, `bbc.co.uk`, `co.uk`. The list has a rule for `co.uk`, so the name one step before it was registered.

Two kinds of rules need care. `*.sch.uk` makes an ending of every name directly below `sch.uk`, because British schools register below their county. `!www.ck` is an exception from `*.ck`. If an ending is newer than the list, only the rule `*` fits, which stands for any last label. Then the last two labels are taken.

On the way to the ending, the loop may come across a domain with customers. For `www.my-site.pages.dev` that is `pages.dev`, and `my-site.pages.dev` is the name of the customer. The loop remembers it and goes on, because only `.dev` has a registry that can be asked. If the typed name has customers itself, as `s3.amazonaws.com` does, it still belongs to the company, and nothing is remembered.

`public_suffixes()` adds `pp.ua` to the first part, so a name below it stays whole. `find_server()` has no RDAP server for such a name, and `python-whois` sends it to `whois.pp.ua`.

The list is written in Unicode, and it holds `公司.cn` in Chinese. So the labels are decoded before they are compared, even if they were typed in their encoded form. What is returned is still cut out of the original name, so nothing can get lost on the way there and back. Some labels start with `xn--` and stand for nothing. `unicode_label()` keeps them as they are, because a strange subdomain is no reason to refuse the domain it belongs to.

### Finding the Server (`find_server()` and `load_services()` in `rdap_lookup.py`)

IANA's list puts endings and servers into pairs. This is what it looks like, shortened to two of them:
```json
{
  "services": [
    [["com"], ["https://rdap.verisign.com/com/v1/"]],
    [["app", "dev", "page"], ["https://pubapi.registry.google/rdap/"]]
  ]
}
```

`find_server()` tries the longest ending of a name first, as RFC 9224 demands, and only accepts an address with HTTPS.

The list is the same for every lookup and has more than 70 KB, so the RFC asks clients to keep a copy and to look at the `Expires` header to see how long. `load_services()` follows three rules:

1. A copy that has not expired is used, and IANA is not asked
2. Otherwise the list is loaded from IANA and saved
3. If IANA is out of reach, an expired copy is better than none, because servers seldom move

`read_copy()` treats a damaged file like a missing one, and `save_copy()` ignores a folder that it cannot write to. The worst that can happen is one more request.

### Asking a Server (`fetch()` and `load_json()` in `rdap_lookup.py`)
```python
def fetch(url: str, redirects: RedirectHandler) -> tuple[bytes, Message]:
    request = urllib.request.Request(url, headers=REQUEST_HEADERS)
    with https_opener(redirects).open(request, timeout=TIMEOUT) as reply:
        return reply.read(MAX_REPLY_SIZE), reply.headers


def load_json(url: str) -> tuple[Any, Message, str]:
    redirects = RedirectHandler(url)
    try:
        body, headers = in_time(fetch, url, redirects)
    except urllib.error.HTTPError as e:
        e.close()
        error_class = NotFoundError if is_missing_record(e) else RdapError
        raise error_class(redirects.url, http_error_text(e)) from e
    except (OSError, HTTPException, ValueError) as e:
        reason = e.reason if isinstance(e, urllib.error.URLError) else e
        raise RdapError(redirects.url, str(reason)) from e

    try:
        return json.loads(body), headers, redirects.url
    except (ValueError, RecursionError) as e:
        raise RdapError(redirects.url, "it sent no JSON") from e
```

Whatever goes wrong becomes an `RdapError`, so the callers have one kind of failure to deal with. That includes building the request, which is why `fetch()` does it too. The address can come out of a record, and Python already refuses `https://[` before anything is sent.

**Two headers:** Every request carries the same two:
```python
REQUEST_HEADERS = {
    "Accept": f"{RDAP_TYPE}, application/json",
    "User-Agent": "rdap-client",
}
```

`Accept` asks for RDAP, because the same address can also have a page for browsers. Without the second line, `urllib` would introduce itself as `Python-urllib`, and the registry of `.org` answers every request under that name with 403. The tool would then ask WHOIS for every `.org` domain, and nobody would notice, because a refusal by RDAP is only shown if WHOIS fails too.

**Status codes:** 404 gets an exception class of its own, because "I have no record of this domain" is an answer and every other error is not. `lookup_rdap()` turns it into an error that names the server. A busy server sends 429 and often a `Retry-After` header. `http_error_text()` passes that on: "429 Too Many Requests, try again in 60 seconds".

Any web server sends a 404 for an address that it does not have. If a registry moves its RDAP server while the copy of IANA's list still has the old address, that 404 says nothing about the domain. `is_missing_record()` tells the two apart:
```python
media_type = error.headers.get("Content-Type", RDAP_TYPE)
return error.code == HTTPStatus.NOT_FOUND and JSON in media_type.lower()
```

RFC 7480 lets an RDAP server send a 404 without any text, so a missing header is no reason for doubt. If there is a text, it has to be JSON. A page in HTML makes the 404 an error like any other, and WHOIS is asked.

**Hostile replies:** A server can send more than anyone wants to read. `MAX_REPLY_SIZE` cuts the reply off, and what is left is not valid JSON. A server can also send 100,000 opening brackets. Python's JSON parser gives up on those with a `RecursionError`, which is not a `ValueError`.

### Following a Redirect (`RedirectHandler` in `rdap_lookup.py`)
```python
class RedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, url: str) -> None:
        self.url = url

    def https_request(self, req: urllib.request.Request) -> urllib.request.Request:
        self.url = req.full_url
        return req

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: HTTPMessage,
    ) -> Any:
        fp.close()
        address = headers.get("Location")
        if address and urljoin(req.full_url, address).startswith(SECURE_SCHEME):
            return super().http_error_302(req, fp, code, msg, headers)

        return None

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302
```

You can see a redirect with `www.gov.uk`: Nominet sends you on from its address for `.uk` to the one for `gov.uk`. `urllib` can follow it alone, and this class changes three things.

**It notes who is asked.** `urllib` calls `https_request()` before every request over HTTPS, the first one and each that a redirect leads to. So `redirects.url` in `load_json()` is always the address of the server that was asked last, and that is the one to name in an error. A redirect can lead to the server of another company (RFC 7480, section 5.2). If that server is down, the one before it has still done its part, and a complaint about it would go to the wrong place.

**The text of a redirect is not read.** `urllib` would read all of it before it moves on, without a limit. The class closes the reply first.

**A redirect is only followed to HTTPS.** `None` means that this handler has no answer, and `urllib` then raises an exception for the reply as it is. `http_error_text()` makes "302 Found, which leads to http://..." of it.

It would not be enough to leave the part for plain HTTP out of the client, as `https_opener()` does. If the system names a proxy for HTTP, and the connection to that proxy is encrypted, `urllib` hands the request to it. The proxy then loads the page without encryption.

A server can choose between five status codes for a redirect. `urllib` looks for a method with the number in its name, so all five names stand for the same method.

### A Deadline for the Whole Reply (`in_time()` in `whois_lookup.py`)
```python
def in_time[T](action: Callable[..., T], *args: Any, **options: Any) -> T:
    outcome: Future[T] = Future()

    def run() -> None:
        try:
            outcome.set_result(action(*args, **options))
        except BaseException as e:
            outcome.set_exception(e)

    thread = Thread(target=run, daemon=True)
    thread.start()
    thread.join(DEADLINE)
    if thread.is_alive():
        raise TimeoutError(f"no complete reply within {DEADLINE:g} seconds")

    return outcome.result()
```

`timeout=TIMEOUT` looks like a limit for the request, and it is not. It is a limit for the socket, which starts to count again with every byte that arrives. A server that sends one byte every nine seconds is never silent for ten seconds, and it can keep a client busy for days. It can do that in the headers, in the body, or in a redirect. The timeout that `python-whois` sets is of the same kind, so WHOIS goes through `in_time()` too.

The action runs in a thread, and `join()` waits for this thread with a limit that no server can reset. If the time is over, the lookup goes on without it. A thread cannot be stopped from outside. This one keeps reading until the program ends, and `daemon=True` makes sure that the program does not wait for it.

The `Future` carries the outcome from one thread to the other. An exception that was raised in the thread is raised again by `result()`, so `load_json()` sees a refused connection exactly as if there were no thread. If the deadline is over, the thread returns nothing. That is why `load_json()` creates the `RedirectHandler` and not `fetch()`: it can still read which server was asked last.

`TIMEOUT` still has a purpose: a dead server with one address is given up after 10 seconds and not after 30. If the server has several addresses, Python tries one after the other and gives each of them 10 seconds. So a dead server with two addresses takes 20 seconds, and one with four is stopped by the deadline after 30.

### Reading a Record (`read_contact()` in `rdap_lookup.py`)
```python
for contact in read_list(record, "entities"):
    match contact:
        case {"roles": [*roles], "vcardArray": [_, [*card]]} if role in roles:
            return read_card(card)
        case {"roles": [*roles], "handle": str(handle)} if role in roles:
            return Contact(handle=handle.strip() or None)
```

JSON from a server can have any form. A member can be missing, `null`, or a text where a list should be, and an access such as `contact["roles"]` fails in more than one way. A `case` describes the form that is expected. Whatever does not have it is skipped, and the rest of the record is still shown.

The second `case` is for a contact without a card, which has only an identifier (`handle`). WHOIS replies can look like that too: the ones for `.cz` name the registrar as `REG-` and a short name. A `Contact` keeps the identifier apart from the name, and `lookup_rdap()` shows it only if there is no name.

**Contact cards:** Names and addresses come as a jCard (RFC 7095), which is a list of lists:
```json
["vcard", [
  ["version", {}, "text", "4.0"],
  ["fn", {}, "text", "Jane Doe"],
  ["org", {"type": "work"}, "text", "Example Company"],
  ["adr", {"cc": "US"}, "text", ["", "", "1 Example Road", "Example City", "", "10001", ""]]
]]
```

`read_card()` prefers the company (`org`) to the person (`fn`), like the WHOIS part of the tool. The country is a code (`cc`) or the last part of the address. A hidden name arrives as an empty text, or as one with nothing but a space in it. Every text is therefore stripped before it is tested. A space counts as true in Python, and the table would show a registrant without a name.

**Statuses:** RFC 8056 made the RDAP names out of the older ones by splitting them into words: `clientHold` became `client hold`. `whois_status()` puts them together again, so it also works for a status that only one registry has, such as `server recover prohibited` for `.fr`. The one name that does not follow the pattern is `active`, which WHOIS calls `ok`. The link to ICANN's page is only added if that page explains the status.

### Asking the Registrar (`find_registrant()` in `rdap_lookup.py`)
```python
known = read_contact(record, "registrant")
url = registrar_url(record)
if not url or (known.name and known.country):
    return known, []

try:
    other = read_contact(load_record(url), "registrant")
except RdapError as e:
    return known, [f"{REGISTRANT_WARNING} {e}"]

registrant = Contact(
    name=known.name or other.name,
    country=known.country or other.country,
    handle=known.handle or other.handle,
)
return registrant, []
```

The link to the registrar is only followed if it can add something that the output shows. For `google.ai` the registry has everything, and the lookup is done after one request. For `google.com` it has no owner, so a second one follows.

`registrar_url()` looks for a link with the relation `related` and an address with HTTPS. A registry can link to a website in the same way, so the type of the link decides: it has to name JSON. The type is optional, though (RFC 9083, section 4.2). A link without one is followed if no other link names JSON. Otherwise the owner could be missing without a word. If such a link leads to a website after all, you get a warning.

Each fact is filled in on its own, and the registry comes first. It may send only the identifier of the owner, while the registrar has the name. Then the name is shown and not the identifier.

A registrar that is down should not take away what the registry has already answered. So the error does not end the lookup, and it does not disappear either. It becomes a warning, because a result without an owner has two possible reasons, and only one of them goes away if you try again.

## WHOIS Implementation

### WHOIS Lookup (`lookup_whois()` in `whois_lookup.py`)
```python
def lookup_whois(name: str) -> WhoisResult | None:
    # "localhost" belongs to no registry
    has_ending = "." in name.strip(".")
    if not has_ending:
        return None

    result = WhoisResult(domain=name)
    client = WhoisClient()
    server = client.IANAHOST

    try:
        server = client.choose_server(name)
        if server is None:
            return None

        text = ask_whois(client, name, server)
        entry = read_reply(name, text)

        # A missing field is None (not all are present for all domains)
        result.registrar = entry.get("registrar")
        result.creation_date = entry.get("creation_date")
        result.expiration_date = entry.get("expiration_date")
        result.updated_date = entry.get("updated_date")

        # Handle status field (can be string or list)
        status = entry.get("status") or []
        result.status = [status] if isinstance(status, str) else status

        # ... name servers, handled the same way ...

        result.dnssec = first_value(entry, "dnssec")
        if result.dnssec is None and (line := DNSSEC_LINE.search(text)):
            result.dnssec = line[1]

        # The registrar only if something is missing and the registry names its server
        result.registrant, result.registrant_country = read_registrant(name, entry)
        is_complete = result.registrant and result.registrant_country
        if not is_complete and (registrar := REGISTRAR_SERVER.search(text)):
            ask_registrar(client, registrar[1], result)

    except OSError as e:
        result.error = f"{server} gave no usable answer: {e}"
    except Exception as e:
        result.error = str(e)

    return result
```

**Three ways to get no answer:**
The client of the library knows the servers of some endings and asks IANA for all others. If IANA names none, there is nobody to ask, and `lookup_whois()` returns `None`. A server that is known can be down, or it can hang up without a word, as some do after too many questions. `ask_whois()` treats an empty reply like a failed connection, so both become an error that names the server.

None of the three says anything about the domain, so none of them may look like a domain that is free.

A reply without a domain name in it is an error too. `read_reply()` raises the same exception for it that the library raises for a phrase it knows, such as `No match for`. The library does not know them all: "The queried object does not exist" is one that it takes for a record without any fields.

**The right server for an ending (`WhoisClient`):**
```python
MISROUTED_ENDING = re.compile(r".+(?:id|hr)|bz|city|group|style|xn--p1acf")
IANA_SERVER = re.compile(r"^whois:[ \t]+(\S+)", re.MULTILINE)


class WhoisClient(whois.NICClient):
    def choose_server(self, domain: str) -> str | None:
        ending = domain.rpartition(".")[2]
        server: str | None = None
        if MISROUTED_ENDING.fullmatch(ending):
            server = self.findwhois_iana(ending)
        elif ending[:1].isalpha():
            server = super().choose_server(domain)

        return server

    def findwhois_iana(self, tld: str) -> str | None:
        line = IANA_SERVER.search(ask_whois(self, tld, self.IANAHOST))
        return line[1] if line else None
```

`WhoisClient` is the client of the library with two methods replaced. The library does not get every ending right. It tests `domain.endswith("id")` without a dot, and that is true for `company.id` and for `company.bid`. So it takes a domain under `.bid`, `.madrid`, `.pid`, or `.android` to the registry of Indonesia, and by the same mistake one under `.ruhr` to the registry of Croatia. In its list of servers, `.bz`, `.city`, `.style`, and `.рус` (`xn--p1acf`) have the one of Russia, and `.group` has the one of a registrar, which only knows the domains that it sold itself.

A server that has nothing to do with an ending has no record of any domain under it. That looks exactly like a domain that nobody has registered. So for these endings `choose_server()` asks IANA, which knows who runs what. For some of them, such as `.bz`, IANA names no WHOIS server, and then none is asked.

No ending starts with a digit. Whoever types `1.2.3.400` meant an IP address and got a number wrong. The library would ask the registry that gives out IP addresses in North America, and it has no domains at all. So `choose_server()` names no server, and the tool says that it knows none.

IANA answers over WHOIS as well, with a line such as `whois: whois.nic.io`. The library has a method for that question too, and it takes an empty reply for an ending without a server. `findwhois_iana()` therefore goes through `ask_whois()`, like every other question. If IANA hangs up without a word, the error names IANA and claims nothing about the ending.

**Two servers for one domain (`ask_registrar()`):**
```python
name = result.domain
try:
    entry = read_reply(name, ask_whois(client, name, server))
    registrant, country = read_registrant(name, entry)
    result.registrant = result.registrant or registrant
    result.registrant_country = result.registrant_country or country
except Exception as e:
    is_unknown = isinstance(e, WhoisDomainNotFoundError)
    reason = f"it sent no record of {name}" if is_unknown else e
    problem = f"{server} gave no usable answer: {reason}"
    result.warnings.append(f"{REGISTRANT_WARNING} {problem}")
```

For a `.com` domain, the registry has the dates, and only the registrar can know the owner. The library can ask both in one call, but it puts the two replies into one text before it reads them. Whatever is wrong with the second one then costs the first one too: a server that is down, a registrar that says `No match for`, or a date like `0000-00-00`, on which the library gives up.

So the two are asked and read one after the other. When the registrar's turn comes, the registry's answer is already in the result, and nothing in this function can take it away. That is why it catches every exception and turns it into a warning, like the one for RDAP. From a reply that can be read, it only takes what the registry left out.

The registry names the server of the registrar in its reply, and `REGISTRAR_SERVER` finds it there:
```python
REGISTRAR_SERVER = re.compile(
    r"^[ \t]*(?:Registrar )?WHOIS Server:[ \t]*(?:\w+://)?([\w-]+(?:\.[\w-]+)+)",
    re.IGNORECASE | re.MULTILINE,
)
```

What stands there is not always a plain name. For `debian.org`, the registry writes the URL `http://whois.gandi.net`, so the pattern skips the scheme and stops at the end of the name. The library has a function for the same task, but it finds no server in a URL, and the owner would be missing without a warning. Other replies have `NIRA` there, which is the name of the registry of `.ng`, or `not defined`. The name of a server has a dot in it, so a word without one is not asked.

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

**A field that is skipped:**
Most parsers of the library do not read the DNSSEC status. The one for `.io` is among them, although the registry sends it. If a parser has no value, `DNSSEC_LINE` looks for the line in the text of the reply.

**A field without a value:**
```python
BLANK_FIELD_TLDS = (".ai", ".jp")
BLANK_FIELD = re.compile(r"^(?:[\w ]+:|(?:\w\. )?\[[\w ]+\])[ \t]*\r?\n", re.MULTILINE)
```

A suspended `.jp` domain has no nameservers. The registry still sends the name of the field, with nothing behind it:
```
[Name Server]
[Signing Key]
```

The library's pattern for it ends with `\[Name Server\]\s*(.+)`. Since `\s*` also stands for a line break, the pattern goes on to the next line, and the domain gets a nameserver called `[signing key]`. A missing date is worse: the next line is no date, and the library gives up on the whole reply. The parser for `.ai` has the same weakness. If the owner is a person without an organization, the registrant is the next line, `Registrant Street: ...`.

So `read_reply()` takes fields without a value out of the replies for these two endings. `BLANK_FIELD` stands for a line with nothing but the name of a field, as `.ai` writes it (`Registrant Organization:`) or as `.jp` does (`[Name Server]`, or `p. [Name Server]` below `.co.jp`). Such a name consists of words, so a line with a comma in it does not fit. This matters for a `.jp` domain that does not exist: the tool shows the whole reply as the error, and one of its sentences ends with a colon too.

Other formats need the lines that are taken out here. In a `.uk` reply, `Registrant:` is a heading, and the name is on the line below it.

A `.jp` reply has a heading like that too, `Contact Information:`, and `BLANK_FIELD` takes it out as well. That is just as important. The library looks for five details of the contact below it, and for a usual address this can take minutes. The tool shows none of them, and without the heading the library does not look for them.

**Text that takes long to read:**
```python
DNSSEC_LINE = re.compile(r"^[ \t]*DNSSEC[ \t]*:[ \t]*(\S+)", re.IGNORECASE | re.MULTILINE)
```

With `\s*` in place of the first `[ \t]*`, `DNSSEC_LINE` would find the same line. But `\s` also stands for a line break, and `^` fits at the start of every line. In a block of blank lines, the search would run to the end of the block from each of them, so ten times as many lines take a hundred times as long. 100,000 blank lines are only 100 KB, and they would take half a minute.

A pattern of your own can be written so that this does not happen. The next section is about patterns that belong to somebody else.

**Status field complexity:**
Some registries return a single status string, others return a list. Normalize to always use a list.

**Why not `whois.whois()`:**
The library has a function that does everything in one line. It also changes the name before it asks, in three ways:

| What it does | Typed | Right name | Name it asks for |
|--------------|-------|------------|------------------|
| It encodes by IDNA 2003 | `faß.de` | `xn--fa-hia.de` | `fass.de` |
| It writes the name in lower case, and Cherokee letters then have another encoding | `ᏣᎳᎩ.ws` | `xn--f9dt7l.ws` | `xn--tz9ata7l.ws` |
| It cuts subdomains off without the rules for wildcards | `www.city.sapporo.jp` | `city.sapporo.jp` | `sapporo.jp` |

Each of the names on the right can be the domain of somebody else. So `lookup_whois()` calls the client of the library (`NICClient`, in the form of `WhoisClient`) and its parsers (`WhoisEntry.load()`) directly. The client gets the name that `registered_name()` has found, in the form in which it goes over the wire, and sends it as it is.

The parsers want the ending in Unicode. The registry of `.рф` has a format of its own, and the library has a parser for it, but it looks for `.рф` and not for `.xn--p1ai`. That is what `unicode_label()` is for here.

### A Limit for Somebody Else's Patterns (`read_in_time()` in `whois_reader.py`)

`python-whois` has about 900 patterns. This is the beginning of the one that finds a mail address in a `.eu` reply:
```
Technical: *Name: *[^\n\r]+\s*Organisation: *[^\n\r]+\s*Language: *
```

A space behind `Name:` can belong to ` *`, to `[^\n\r]+`, or to `\s*`. So there are 55 ways to divide ten spaces between the three. If the pattern does not fit in the end, Python has to try all of them, and the ways of one gap are combined with those of the next. The whole pattern has five such gaps. That makes 55 × 55 × 55 × 55 × 55 ways, about 500 million. A line with its words and ten spaces behind each has 97 characters, and Python needs about half a minute to find out that there is no mail address in it. With twenty spaces, there are 800 times as many ways, and it would need hours.

An attack with a text like this is called ReDoS, which is short for "regular expression denial of service". A WHOIS server can send one. So can anybody on the way, because WHOIS is not encrypted.

Four remedies come to mind, and none of them is enough here:

1. **Write a better pattern.** This is the right thing to do for a pattern of your own. It would have to be done for all those of the library, and again after each update
2. **Take the dangerous part out of a reply first.** A rule for that covers what its author has thought of, such as lines or gaps that are far too long. The line above has neither
3. **Set a deadline in a thread**, as `in_time()` does. Python lets no other thread run until a search is over. The one that waits would not even notice that its time is up
4. **Use an alarm signal.** It does end a search, just like Ctrl+C. But Python only handles signals in the main thread, so this fails in a program that looks up domains in several threads. Windows has no such signal at all

What always works is to stop a whole process. The operating system can do that at any time, whatever the process is busy with. So every reply is read in one of its own:
```python
PROGRAM = f"""
import json, sys
sys.path, *question = json.load(sys.stdin.buffer)
from {__name__} import main
main(*question)
"""


def read_in_time(domain: str, text: str) -> dict[str, Any]:
    question = json.dumps([module_folders(), READING_TIME, domain, text])
    try:
        reader = subprocess.run(
            [sys.executable, "-P", "-c", PROGRAM],
            input=question.encode(),
            env=os.environ | {"PYTHONPATH": "", "PYTHON_COLORS": "0"},
            capture_output=True,
            check=True,
            timeout=READING_TIME,
        )
    except subprocess.TimeoutExpired:
        raise TimeoutError("its reply takes too long to read") from None
    except subprocess.CalledProcessError as e:
        output = e.stderr.decode(errors="replace").splitlines()
        reason = output[-1] if output else e
        raise RuntimeError(f"The reply could not be read: {reason}") from e
    except OSError as e:
        raise RuntimeError(f"The reply could not be read: {e}") from e

    fields: dict[str, Any] | None
    fields, error, is_missing = json.loads(reader.stdout, object_hook=restore_date)
    if fields is None:
        raise WhoisDomainNotFoundError(error) if is_missing else WhoisError(error)

    return fields
```

`subprocess.run()` starts a second Python with `PROGRAM`, hands it the reply, and kills it if there is no answer after ten seconds. No ordinary reply needs that long. The library reads most of them in less than a millisecond, and the slowest ones, those for `.hk`, take up to a second or so. Starting the process takes less than a tenth of a second. That is also why this code has a file of its own. If the process had to import the rest of the tool, it would take two to three times as long to start.

`TimeoutError` is an `OSError`, so `lookup_whois()` treats it like a server that is down and names the server. If the process cannot do its work, that is not the fault of the server. The error then has the last line that Python wrote, such as `ModuleNotFoundError: No module named 'whois'`. With `PYTHON_COLORS=0`, there are no color codes in it.

**The process has to find the same modules as the tool, and nothing else:**
```python
def module_folders() -> list[str]:
    own_folder = str(Path(__file__).parents[1])
    folders = [folder for folder in sys.path if isinstance(folder, str) and folder]
    return folders if own_folder in folders else [own_folder, *folders]
```

`sys.path` lists the folders in which Python looks for modules. The tool sends its list along, and `PROGRAM` takes it over before it imports anything else. Three details matter:

- **An empty entry stands for the current folder.** Every Python shell has one. A file called `json.py` among your downloads would be run in place of the module with that name, so the entry is left out. `-P` and the empty `PYTHONPATH` keep Python from looking there before it has the list
- **That entry can be the only one that leads to the tool.** It is if you start a Python shell in the source folder and nothing is installed. So the folder that this file came from is added in front if the list does not have it
- **`PYTHONPATH` is no way to send the list.** It has a colon between two folders, so a folder with a colon in its name would become two that do not exist. JSON has no such problem

**What goes back and forth is JSON.** `json.dumps()` writes every character outside ASCII as an escape code, so both sides understand each other whatever encoding the system has. JSON has no dates, and the library leaves a date as text if it only consists of digits. So `mark_date()` writes a real date as `{"isoformat": "2030-01-31T00:00:00+00:00"}`, and `restore_date()` makes a date of it again.

**The other side** is `main()` in the same file:
```python
def main(limit: float, domain: str, text: str) -> None:
    faulthandler.dump_traceback_later(2 * limit, exit=True)
    try:
        entry = WhoisEntry.load(domain, text)
        answer = json.dumps([entry, None, False], default=mark_date)
    except Exception as e:
        is_missing = isinstance(e, WhoisDomainNotFoundError)
        answer = json.dumps([None, str(e), is_missing])

    sys.stdout.buffer.write(answer.encode())
```

The first line is for the case that the tool itself is killed while it waits. Nobody would be left to stop the process, and it could run for hours. `faulthandler` is made for finding out where a program hangs. Its clock is written in C and does not wait for Python, so no search can hold it up. With `exit=True` it ends the process, here after twice the time.

**One limit is left in `ask_whois()`:**
```python
if len(reply) > MAX_REPLY_LENGTH:
    raise ConnectionError(f"it sent more than {MAX_REPLY_LENGTH} characters")
```

The time limit covers the reading, and not what comes after it. If a domain does not exist, the error is the whole reply. The library finds that out at once, but Rich can need a minute to print 5 MB of text. A usual reply has less than 10,000 characters, so one with more than 65,536 is refused.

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

`autouse=True` applies this to every test, so no test can reach the internet by accident. A query to an address without a server times out. It does so at once and not after three seconds, so a test would not notice if the tool forgot to set a limit. `FakeNetwork` therefore looks at the limit of each query and fails the test if there is none. `network.resolv_conf` names `SYSTEM_RESOLVER` as the DNS server of the system, and a test can replace that text to see what happens on a machine without one.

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

WHOIS works the same way. `python-whois` stays real, from the choice of the server to the parser, and only its socket is replaced. The `whois_replies` fixture holds the raw text for each name:
```python
whois_replies["company.io"] = "Domain Name: company.io\nRegistrar: Example Registrar\n"
```

The name has to match exactly what goes over the wire. A test for a subdomain scripts the reply for the registered name and nothing else, so it fails if the tool asks for any other name.

For RDAP, the `web` fixture replaces the socket under Python's HTTP client. A test scripts the bytes that a server would send:
```python
web.pages["https://rdap.registry.example/domain/company.dev"] = page("", HTTPStatus.NOT_FOUND)
```

An address without a page refuses the connection, and so does WHOIS for a name without a reply. Everything above the socket is real, so a test for a redirect follows a redirect. `web.urls` lists what was asked for, which is how a test can show that something was not asked. `web.connections` holds the connections themselves. One test looks at them to make sure that each has a timeout and checks the certificate, because nobody would notice from the results if one of these got lost.

A page or a reply can also be an exception such as `TimeoutError("timed out")`, or an `Event`, which keeps the client waiting. That is how the deadline is tested. The `endless` fixture is a server that never finishes, so the outcome does not depend on how fast the machine is.

The limit for reading a reply is tested in the same way. `test_reply_cannot_hold_the_tool()` in `test_whois.py` sets `READING_TIME` to half a second and has six replies that keep the library busy for far longer. No machine reads one of them that fast, so the test does not have to measure any time. The tests in `test_whois_reader.py` also ask the library directly and compare, because a reply must not mean something else after its way through another process.

`test_registration_reads_the_same_over_both_services()` in `test_rdap.py` describes one registration twice, as RDAP and as WHOIS, and expects the same `WhoisResult` from both. It fails if either reader gets a name, a date, or a status wrong.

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

### Testing Every Character (`TestParseName` in `test_resolver.py`)
```python
def test_character_between_letters_is_only_changed_by_idna_2008(self) -> None:
    for char, sent in changed_characters("a", "b").items():
        assert sent == idna.decode(idna.encode(f"a{char}b", uts46=True))
```

"No character turns into another one unnoticed" is a promise about all characters. A few examples cannot show that it holds, because the exceptions are where nobody looks for them. So `changed_characters()` puts each of the about 155,000 characters that Unicode has outside ASCII between two letters, and collects those that come out as something else. The test then compares them with what the `idna` package makes of the same label.

With one name per character, the test would take several times as long. The function puts 16 characters into each name instead, and only cuts a name in half if it is refused or changed. Most scripts pass in one go, and the search ends at the single character that is responsible.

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
registrant = first_value(entry, *REGISTRANT_FIELDS)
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

IANA's list of RDAP servers is the exception (`load_services()` in `rdap_lookup.py`). It does not depend on what you look up, and IANA says when it expires.

What the server says can still be old. `query`, `reverse`, and `batch` ask a resolver with the RD (Recursion Desired) bit set, and a resolver may answer from its cache until the TTL runs out. `trace` leaves the bit out and asks the zone's own servers. Use it when you need to know what a zone publishes right now.

Next, see `04-CHALLENGES.md` for ways to extend this project.
