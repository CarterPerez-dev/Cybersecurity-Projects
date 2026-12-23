# Architecture and Design

## System Architecture

The DNS lookup tool follows a clean three-layer architecture:
```
┌─────────────────────────────────────────────┐
│          User Interface Layer               │
│  (CLI commands, argument parsing)           │
│                                             │
│  File: cli.py                               │
│  Framework: Typer + Rich                    │
└──────────────┬──────────────────────────────┘
               │
               ├─> query()
               ├─> reverse()
               ├─> trace()
               ├─> batch()
               └─> whois()
               │
┌──────────────▼──────────────────────────────┐
│         Business Logic Layer                │
│  (DNS resolution, data processing)          │
│                                             │
│  Files: resolver.py, whois_lookup.py        │
│  Library: dnspython                         │
└──────────────┬──────────────────────────────┘
               │
               ├─> DNS Protocol (UDP:53, TCP:53 for long replies)
               ├─> WHOIS Protocol (TCP:43)
               │
┌──────────────▼──────────────────────────────┐
│         Presentation Layer                  │
│  (Output formatting, visualization)         │
│                                             │
│  File: output.py                            │
│  Library: Rich                              │
└─────────────────────────────────────────────┘
```

This separation allows:
- Testing business logic without CLI
- Switching output formats without changing resolution logic
- Adding new commands without modifying core resolver

## Data Flow Architecture

### Single Domain Query Flow
```
User: dnslookup query example.com
            │
            ▼
    cli.py: query()
            │
            ├─> Parse arguments, server_callback() checks --server
            ├─> parse_record_types() → [A, AAAA, MX, ...]
            │
            ▼
    resolver.py: lookup()
            │
            ├─> parse_name() → dns.name.Name
            ├─> create_resolver() → dns.asyncresolver.Resolver
            ├─> Start timer
            ├─> Create tasks for each record type
            │
            ▼
    resolver.py: query_record_type()
            │
            ├─> await resolver.resolve(name, "A")
            ├─> await resolver.resolve(name, "AAAA")
            ├─> ... (parallel execution)
            │
            ▼
    asyncio.gather() → collect results
            │
            ▼
    DNSResult object (records + metadata)
            │
            ▼
    output.py: print_results_table()
            │
            └─> Rich Table → Terminal
```

### Batch Query Flow
```
User: dnslookup batch domains.txt
            │
            ▼
    cli.py: batch()
            │
            ├─> read_domains(): no comments, no empty lines
            ├─> check_output(): can the results be saved?
            │
            ▼
    resolver.py: batch_lookup()
            │
            └─> [lookup(d1), lookup(d2), ..., lookup(dn)]
                      │
                      ├─> asyncio.Semaphore: a lookup waits for a free slot
                      ▼
            asyncio.gather() → parallel execution
                      │
                      ▼
            [DNSResult, DNSResult, DNSResult, ...]
                      │
                      ├─> --output: save_results() → file
                      ├─> --json:   results_to_json() → stdout
                      ▼
    output.py: print_batch_results()
```

The key optimization: domains are queried concurrently, but never with more than `MAX_CONCURRENT_QUERIES` (100) queries in flight. Every query opens a socket, and a process may only have so many files and sockets open (`ulimit -n` prints the limit, often 1024). Without a bound, a list of 400 domains with three record types each asks for 1200 sockets, and every query past the limit fails before it is sent.

The table has one column per requested record type. An A cell shows the first address and the other cells show a count. `-` means the domain has no such record, and `err` means the query failed, with the reason listed under the table. A null MX is no mail server, so it counts as `-` too.

All seven types fit into 80 columns. On a narrower terminal the table is cut off on the right, because the counts are worth nothing without the domain on the left. `--json` always has everything.

The line under the table shows how long the whole run took. The time in each row is no use for that. The lookups overlap, so adding up the rows counts the same second many times over.

### DNS Trace Flow
```
User: dnslookup trace example.com
            │
            ▼
    cli.py: trace()
            │
            ▼
    resolver.py: trace_dns()
            │
            ├─> Start at root servers [.]
            │   └─> Query a.root-servers.net:198.41.0.4
            │       Response: "Refer to .com servers"
            │
            ├─> Query .com TLD server
            │   └─> Get NS records for example.com
            │       Response: "Refer to ns1.example.com and ns2.example.com"
            │
            ├─> Query authoritative server
            │   ├─> ns1.example.com
            │   │   No reply → ask the next server of the zone
            │   └─> ns2.example.com
            │       Response: "A 93.184.216.34" (answer!)
            │
            └─> Build TraceResult with one hop per server asked
                      │
                      ▼
    output.py: print_trace_result()
            └─> Rich Tree visualization
```

This mimics how a real recursive resolver operates. One difference is worth knowing: when a nameserver's address does not come with the referral, the trace looks it up through your normal resolver instead of tracing that name too.

## Core Data Structures

### RecordType Enum (in `resolver.py`)
```python
class RecordType(StrEnum):
    A = "A"
    AAAA = "AAAA"
    MX = "MX"
    NS = "NS"
    TXT = "TXT"
    CNAME = "CNAME"
    SOA = "SOA"
    PTR = "PTR"
```

Using `StrEnum` provides type safety while allowing string comparison. The values match DNS protocol record type names exactly.

### DNSRecord Dataclass (in `resolver.py`)
```python
@dataclass
class DNSRecord:
    record_type: RecordType
    value: str
    ttl: int
    priority: int | None = None
```

Represents a single DNS resource record. The `priority` field is `None` for most record types but populated for MX records by `extract_record_value()`.

### DNSResult Dataclass (in `resolver.py`)
```python
@dataclass
class DNSResult:
    domain: str
    records: list[DNSRecord] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    query_time_ms: float = 0.0
    nameserver: str | None = None
    failed_types: list[RecordType] = field(default_factory=list)
```

Aggregates all information about a query. Using `field(default_factory=list)` prevents mutable default argument bugs. `errors` holds text for people and scripts, and `failed_types` tells the batch table which cells it knows nothing about.

### TraceHop and TraceResult (in `resolver.py`)
```python
@dataclass
class TraceHop:
    zone: str              # ".", "com", "example.com"
    server: str            # "a.root-servers.net"
    server_ip: str | None  # "198.41.0.4", None if the name did not resolve
    response: str          # Human-readable response, or why there was none
    is_authoritative: bool = False  # AA bit of the reply

@dataclass
class TraceResult:
    domain: str
    hops: list[TraceHop] = field(default_factory=list)
    final_answer: str | None = None
    error: str | None = None
```

Models the complete resolution path through DNS hierarchy.

## Component Interaction Patterns

### Resolver to Output Decoupling

The resolver never imports output. It returns data structures. The CLI layer calls both:
```python
# cli.py, query()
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
```

This allows:
- Different output formats (JSON, table, CSV)
- Testing resolver without terminal
- Using resolver in other projects

### Error Handling Strategy

dnspython raises an exception whenever a query does not return records. Only one of those exceptions can describe a normal result, so `query_record_type()` in `resolver.py` catches only that one:
```python
except dns.resolver.NoAnswer as e:
    if is_referral(e.response()):
        raise dns.exception.DNSException(
            "The server only refers to other servers"
        ) from None
```

`NoAnswer` stands for two different replies. In one, the server knows the name and says that it lacks this record type. That is a result, and the list of records stays empty. In the other, the server does not know the name and only lists servers that might. `is_referral()` recognizes it by NS records without an SOA record (RFC 2308), sent by a server that does not claim to be authoritative.

The referral and everything else (NXDOMAIN, SERVFAIL, a timeout, an unreachable network) travel up to `lookup()`, which accumulates them in the `DNSResult.errors` list. This allows partial results (some record types succeed, others fail) without ever turning a failure into "no records".

Two things can go wrong before the first query: the text is not a valid name, or the system has no DNS server configured. Both concern all record types, so `lookup()` checks them first and reports them once.

The CLI then prints what it has and exits with code 1. A script can rely on that code, or read `errors` from the JSON.

### Async Execution Model

`query`, `reverse`, and `batch` use `asyncio`, because their queries do not depend on each other. A trace has nothing to run in parallel: each reply decides which server is asked next, so `trace_dns()` is an ordinary function. Key pattern (`lookup()` in `resolver.py`):
```python
tasks = [query_record_type(name, rt, resolver) for rt in record_types]
query_results = await asyncio.gather(*tasks, return_exceptions=True)

for record_type, query_result in zip(record_types, query_results, strict=True):
    if isinstance(query_result, dns.resolver.NXDOMAIN):
        error = error_text(query_result)
        if error not in result.errors:
            result.errors.append(error)
    elif isinstance(query_result, BaseException):
        result.failed_types.append(record_type)
        result.errors.append(f"{record_type}: {query_result}")
    else:
        result.records.extend(query_result)
```

NXDOMAIN gets its own branch because it is about the name. Seven record types would otherwise report the same fact seven times.

`return_exceptions=True` makes `gather()` wait for every task and hand over exceptions like results. Without it, `gather()` raises the first exception at once. It does not cancel the other tasks: they go on without anyone waiting for them, and their results are lost.

## DNS Protocol Implementation

### Creating a Resolver (`create_resolver()` in `resolver.py`)
```python
def create_resolver(
    nameserver: str | None = None,
    timeout: float = 5.0,
) -> dns.asyncresolver.Resolver:
    resolver = dns.asyncresolver.Resolver(configure=not nameserver)
    resolver.timeout = timeout
    resolver.lifetime = timeout * 2  # Total query lifetime

    if nameserver:
        resolver.nameservers = [nameserver]

    return resolver
```

Two timeout values:
- `timeout`: Per-query timeout
- `lifetime`: Total time including retries

`configure=not nameserver` reads `/etc/resolv.conf` only when its servers are needed. dnspython raises an exception if that file names no server, and a broken system setup is just when you want to ask a server of your own choice.

### Extracting Record Values (`extract_record_value()` in `resolver.py`)

Different record types have different response structures:
```python
if record_type == RecordType.A or record_type == RecordType.AAAA:
    value = rdata.address  # Simple IP string
elif record_type == RecordType.MX:
    value = name_text(rdata.exchange)
    priority = rdata.preference  # MX-specific
elif record_type in (RecordType.NS, RecordType.CNAME, RecordType.PTR):
    value = name_text(rdata.target)  # FQDN
```

`name_text()` leaves out the dot at the end of a fully qualified domain name. The name of the DNS root is nothing but that dot, so there it stays. A null MX (`0 .`) would otherwise look like a mail server without a name.

### Trace Implementation Deep Dive

`trace_dns()` in `resolver.py` implements iterative DNS resolution as a single loop. Three variables describe where it is: the `name` it resolves, the `zone` it has reached, and the `servers` of that zone it has not asked yet. Each pass asks one server and records one hop.

**1. Start at the root**
```python
zone = dns.name.root
servers = list(ROOT_SERVERS)

while servers:
    server, address = servers.pop(0)
```

**2. Ask one server** (`query_server()`)
```python
query = dns.message.make_query(name, rdtype, flags=0)
response, _ = dns.query.udp_with_fallback(query, server_ip, timeout=TRACE_TIMEOUT)
```

`flags=0` leaves out the RD (Recursion Desired) bit, so the server says what it knows itself instead of fetching the answer elsewhere. A UDP reply without extensions holds at most 512 bytes. A longer one arrives cut short with the TC (truncated) bit set, and `udp_with_fallback()` then repeats the query over TCP.

If the server is silent or refuses, the hop records why and the loop asks the next server of the zone. The trace only fails when the list is empty.

**3. Read the reply**

| Reply | Meaning | Next step |
|-------|---------|-----------|
| A CNAME whose target the zone cannot answer for | Alias | Start at the root again with the new name |
| Records of the requested type | The answer | Stop |
| An SOA record of a zone that has no say about the name | Lame server | Ask the next server of this zone |
| NXDOMAIN | The name does not exist | Stop |
| An SOA record in the authority section, or an empty authoritative reply | The name exists without this record type | Stop |
| NS records for a zone closer to the name | Referral | Ask the servers of that zone |
| Anything else | Lame server | Ask the next server of this zone |

The order matters twice. A denial comes with the SOA record of the zone it speaks for, so that record is checked before the denial is believed. And RFC 2308 allows a "no such record" reply to carry an SOA record and NS records together. Read as a referral, it would send the trace back to the server it just asked.

**4. Only move closer to the name** (`find_referral()`)
```python
if (rrset.rdtype == dns.rdatatype.NS and rrset.name != zone
        and rrset.name.is_subdomain(zone) and name.is_subdomain(rrset.name)):
    return rrset
```

A misconfigured server can refer a zone to itself or back up to the root. Following that would loop forever. This rule only accepts a zone below the current one that still contains the name, and a name has a limited number of labels, so the walk has to end.

A hostile zone has two more ways to keep a trace busy: hundreds of dead nameservers, or a chain of CNAMEs that never ends. `MAX_TRACE_HOPS` stops both after 50 servers.

**5. Use glue records** (`referral_servers()`)

Glue records provide IP addresses for nameservers to avoid circular dependencies.
```python
glue = response.get_rrset(
    response.additional,
    rdata.target,
    dns.rdataclass.IN,
    dns.rdatatype.A,
)
```

Servers with glue are asked first. The address of any other server is only looked up when its turn comes.

**6. Believe a server only about its own zone** (`find_alias()` and `find_soa()`)

A server can add the address of a CNAME target to its reply even if the target belongs to someone else. The trace ignores such an address and asks the target's own servers. Resolvers call this a bailiwick check and use it against cache poisoning.

The same goes for a denial. A server that was never set up for the zone may still say that the name does not exist, with the SOA record of the root or of some other zone. `find_soa()` finds that record. The trace accepts it from the current zone, or from one below it that holds the name, because one server can host both. With any other SOA record the server is lame, and the next one is asked.

## Output Formatting Architecture

### Rich Console Integration

All output goes through two shared console instances in `output.py`:
```python
class PlainConsole(Console):
    def __init__(self, stderr: bool = False) -> None:
        super().__init__(markup=False, emoji=False, stderr=stderr)

    def render_str(self, text: str, **options: Any) -> Text:
        return super().render_str(escape_controls(text), **options)


console = PlainConsole()
error_console = PlainConsole(stderr=True)
```

This ensures consistent styling and supports color detection. Three decisions are built into these lines.

**Results and messages use different streams.** `console` prints results to stdout. Warnings, errors, and the spinner go to stderr through `error_console`. That is what makes `dnslookup query example.com --json | jq` work.

**Markup is off.** By default Rich reads `[bold]` in any string as a style and `:b:` as an emoji. That is handy for your own text and a problem for text from DNS, because whoever runs a zone chooses what its records say. With markup on, these records break the output:

| Record value | What Rich does with it |
|--------------|------------------------|
| `v=spf1 [include everything] -all` | Prints `v=spf1  -all`, so part of the record is hidden |
| `hello [/] world` | Raises `MarkupError`, so the tool shows nothing at all |
| `2001:db8:1:b::10` | Replaces `:b:` with an emoji, so the address is wrong |

**Control characters are shown, not sent.** Some characters are commands to the terminal. Most commands start with the escape character: `ESC[2J` clears the screen, and `ESC]0;` sets the window title. A WHOIS server can put them into the name of an organization, and Rich passes them on. That is enough to wipe out a warning or to fake a result. Rich calls `render_str()` for every string it prints, so that is where `escape_controls()` turns the command into the visible text `\x1b[2J`.

With these defaults a plain string is safe whatever it contains, so there is nothing to remember to escape. Fixed labels opt in to markup through `fixed_label()`. The one case that needs attention is a value with a style. Rich leaves a ready-made `Text` object alone, so such a value is built with `plain(value, "bold white")`, which escapes it in the same way.

JSON is safe already, because `json.dumps()` escapes control characters. It has another problem. `console.print()` wraps long lines at the width of the terminal, and at 80 columns when there is no terminal. A line break inside a JSON string is a syntax error, so `print_json()` writes the text unwrapped:
```python
if sys.stdout.isatty():
    console.out(payload)
else:
    print(payload)
```

### Record Type Coloring (`RECORD_COLORS` in `output.py`)
```python
RECORD_COLORS: dict[RecordType, str] = {
    RecordType.A: "green",
    RecordType.AAAA: "blue",
    RecordType.MX: "magenta",
    RecordType.NS: "cyan",
    RecordType.TXT: "yellow",
    RecordType.CNAME: "red",
    RecordType.SOA: "white",
    RecordType.PTR: "bright_cyan",
}
```

Colors help visually distinguish record types in mixed-type queries.

### TTL Formatting (`format_ttl()` in `output.py`)

Converts seconds to human-readable format:
```python
if ttl >= 86400:
    days = ttl // 86400
    return f"{days}d"
elif ttl >= 3600:
    hours = ttl // 3600
    return f"{hours}h"
```

This makes TTL values easier to understand at a glance.

### Tree Visualization for Traces (`print_trace_result()` in `output.py`)
```python
for zone, hops in groupby(result.hops, key=lambda hop: hop.zone):
    zone_node = tree.add(plain(get_zone_label(zone), "bold yellow"))

    for hop in hops:
        server_style = "green" if hop.is_authoritative else "cyan"
        server_line = fixed_label(f"[{server_style}]:arrow_right:[/] ")
        server_line.append_text(plain(hop.server, server_style))
        server_line.append_text(plain(f" ({hop.server_ip or 'no address'})", "dim"))
        zone_node.add(server_line).add(plain(hop.response, "dim"))
```

Groups hops by zone for clearer visualization. `groupby()` starts a new group whenever the zone changes. Servers of one zone that were tried in turn share a branch, while the second walk after a CNAME gets branches of its own.

## Configuration and Dependency Management

### Project Configuration (`[project]` in `pyproject.toml`)
```toml
[project]
name = "dnslookup-cli"
version = "0.2.0"
license = "AGPL-3.0-or-later"
dependencies = [
    "dnspython[idna]>=2.9.0",  # DNS protocol library, with IDNA 2008
    "rich>=14.2.0",            # Terminal formatting
    "typer>=0.20.0",           # CLI framework
    "python-whois>=0.9.6",     # WHOIS lookups
]
```

Minimal dependencies keep the project lightweight.

### Development Tools (`dev` in `pyproject.toml`)
```toml
[project.optional-dependencies]
dev = [
    "pytest>=8.0.0",
    "pytest-asyncio>=0.25.0",  # Test async code
    "pytest-cov>=6.0.0",       # Coverage reporting
    "ruff>=0.9.0",             # Linting
    "mypy>=1.15.0",            # Type checking
]

[dependency-groups]
dev = ["yang-fmt>=1.0.0"]      # Formatting
```

The published package lists its optional dependencies, but not its dependency groups. That is why the formatter is in a group: it comes from GitHub, and PyPI does not have it.

## Task Automation (justfile)

The justfile provides convenient commands, for example:
```make
run *ARGS:
    uv run dnslookup {{ARGS}}

lookup domain *ARGS:
    uv run dnslookup query {{domain}} {{ARGS}}

format:
    uv run yang -r -i dnslookup/ tests/

ci: lint typecheck test
```

This simplifies development workflow without requiring knowledge of `uv` syntax. `just lookup example.com` is short for `dnslookup query example.com`. `just ci` runs the linter, the format check, the type checker, and the tests.

## Security Considerations in Architecture

**1. No persistent state**: Each run is independent
- Nothing is stored that could be corrupted or go stale
- Simple to reason about
- This is no protection against cache poisoning. `query` shows what the resolver has in its cache, right or wrong. `trace` asks the zone's own servers, and needs the resolver only for a nameserver whose address does not come with the referral

**2. Explicit DNS server selection**: User controls which resolver to trust
- `--server` takes an IP address. A hostname would have to be looked up first, by the resolver you are trying to avoid
- Works on a system without a DNS server of its own
- Can test against authoritative nameservers
- Useful for validating DNS propagation

**3. Timeout enforcement**: Network operations can't hang indefinitely
- `timeout` per query (`create_resolver()` in `resolver.py`)
- `lifetime` for total operation (also in `create_resolver()`)
- A trace waits `TRACE_TIMEOUT` (3 seconds) for each reply and asks at most `MAX_TRACE_HOPS` (50) servers

**4. Error transparency**: All errors surfaced to user
- No silent failures
- User can investigate issues
- Scripts see exit code 1

**5. The name you type is the name that is asked**: No quiet replacement by a similar one
- International names are encoded by IDNA 2008, as in a browser
- A name that would turn into a different domain is refused

**6. Untrusted text is never interpreted**: Records and WHOIS replies are written by strangers
- Markup and emoji codes are off on both consoles
- Control characters are shown as escape codes
- JSON is written exactly as it was serialized
- A server's reply only counts for names in its own zone

Next, see `03-IMPLEMENTATION.md` for detailed code walkthroughs.
