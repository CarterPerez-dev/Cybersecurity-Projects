# DNS Concepts and Security Implications

## DNS Protocol Fundamentals

DNS (Domain Name System) is a distributed hierarchical database that translates human-readable domain names into IP addresses. Understanding DNS deeply is critical for both defending networks and understanding attack vectors.

### The DNS Hierarchy
```
                          [Root Servers]
                         a-m.root-servers.net
                               |
                    +----------+----------+
                    |                     |
              [.com TLD]              [.org TLD]
           TLD nameservers         TLD nameservers
                    |                     |
              +-----+-----+               |
              |           |               |
         [example.com] [google.com]  [example.org]
      Authoritative NS  Authoritative NS
```

The trace command (`trace_dns()` in `resolver.py`) implements walking this hierarchy. It starts at the root servers in `ROOT_SERVERS`:
```python
ROOT_SERVERS: list[NameServer] = [
    ("a.root-servers.net", "198.41.0.4"),
    ("b.root-servers.net", "170.247.170.2"),
    ("c.root-servers.net", "192.33.4.12"),
]
```

There are 13 logical root servers (actually hundreds of physical servers via anycast), and every DNS resolver has their addresses hardcoded. Three are enough for a trace: the second and third are only asked if the one before them does not answer.

### DNS Record Types

The project supports eight record types (`RecordType` in `resolver.py`):

**A Record (IPv4 Address)**
- Maps domain to 32-bit IPv4 address
- Example: `a.root-servers.net → 198.41.0.4`
- Security note: Can be hijacked to redirect traffic

**AAAA Record (IPv6 Address)**
- Maps domain to 128-bit IPv6 address
- Attackers increasingly target IPv6 due to less monitoring

**MX Record (Mail Exchanger)**
- Specifies mail servers for a domain
- Has a priority field (`extract_record_value()` in `resolver.py` returns it next to the server)
- A single record `0 .` is a null MX (RFC 7505) and means that the domain accepts no mail
- Security: Reveals email infrastructure, can be spoofed for phishing

**NS Record (Name Server)**
- Delegates a zone to specific DNS servers
- Critical for understanding DNS hierarchy
- Attackers target these for DNS hijacking

**TXT Record (Text Data)**
- Arbitrary text, often used for:
  - SPF (email sender verification)
  - DKIM (email signing)
  - Domain verification
  - Sometimes abused for DNS tunneling

**CNAME Record (Canonical Name)**
- Alias from one domain to another
- Can create long chains that impact performance
- Security: Can be used to hide real infrastructure

**SOA Record (Start of Authority)**
- Contains zone metadata, of which the tool shows the primary nameserver and the serial number
- Reveals zone transfer configuration

**PTR Record (Pointer)**
- Reverse DNS mapping (IP → hostname)
- Used in email validation and logging
- Absence indicates poor infrastructure hygiene

### How DNS Resolution Works

When you query `www.example.com`, here's what happens (implemented in `trace_dns()` in `resolver.py`):

1. **Query Root Server**
   - Ask a root server about `www.example.com`
   - Root refers to `.com` TLD servers

2. **Query TLD Server**
   - Ask a TLD server the same question
   - TLD refers to authoritative nameservers

3. **Query Authoritative Server**
   - Get the actual answer
   - The server sets the AA (Authoritative Answer) bit in its reply

4. **Cache Result**
   - A resolver keeps the answer for as long as its TTL allows
   - This tool keeps nothing between two runs. `query`, `reverse`, and `batch` ask a resolver that does have a cache, so what they show can be as old as the TTL. `trace` asks the zone's own servers

Every step asks the full question, and each server answers with what it knows. If the answer is a CNAME into another zone, the walk starts again at the root for the new name.

An answer without the AA bit comes from a server that does not speak for the zone, such as a cache. If that happens at a root server, a resolver between you and the root is replying in its place, which is how a trace exposes a network that intercepts DNS.

The trace command shows all of this as a tree (`print_trace_result()` in `output.py`).

## Security Concepts

### DNS Cache Poisoning (CVE-2008-1447, Kaminsky Attack)

DNS responses lack strong authentication. An attacker can:
1. Send query to victim's DNS server
2. Flood with forged responses before real answer arrives
3. If forged response arrives first and has correct transaction ID, it's cached

**Defenses:**
- DNSSEC (cryptographic signatures)
- Randomized source ports
- Transaction ID randomization

This tool doesn't implement DNSSEC validation but shows you raw DNS data to understand what could be spoofed.

### DNS Tunneling (MITRE T1071.004)

Exfiltrating data through DNS queries. An attacker might:
1. Encode stolen data in subdomain: `<base64-data>.attacker.com`
2. Their authoritative server logs all queries
3. Data extracted from DNS query logs

The TXT record support in this tool shows how much data can fit in DNS (`extract_record_value()` in `resolver.py`):
```python
elif record_type == RecordType.TXT:
    value = rdata.to_text()
```

TXT records can be 255 characters per string, multiple strings per record.

### DNS Reconnaissance (MITRE T1590.002)

Attackers use DNS to map infrastructure before attacks:
- A/AAAA records reveal IP addresses and hosting providers
- MX records show email infrastructure
- NS records expose DNS provider
- TXT records leak SPF/DKIM configurations

The batch command (`batch()` in `cli.py`) demonstrates automated reconnaissance at scale.

### DNS Amplification DDoS

Attacker sends small DNS queries with spoofed source IP (victim's address). DNS server sends large responses to victim. Amplification factor can be 50x.

**How to spot it:**
- Unusual query patterns
- High volume of ANY queries (deprecated)
- Queries for large TXT/DNSSEC records

### DNS Hijacking

Compromising DNS infrastructure to redirect traffic:
- **Registrar compromise**: Change nameserver records
- **Nameserver compromise**: Modify zone files
- **Cache poisoning**: Inject false records into resolvers
- **BGP hijacking**: Route DNS traffic to attacker

Real incidents:
- **Sea Turtle** (2019): Targeted government DNS infrastructure
- **MyEtherWallet** (2018): BGP hijack redirected to phishing site

### International and Lookalike Names

A hostname in DNS consists of ASCII letters, digits, and hyphens. Other letters are translated first, and the result starts with `xn--`: `bücher.de` becomes `xn--bcher-kva.de`. The standard for this translation is called IDNA. It exists in two versions that disagree about a few letters:

| Typed | IDNA 2003 | IDNA 2008 (browsers, registries) |
|-------|-----------|----------------------------------|
| `faß.de` | `fass.de` | `xn--fa-hia.de` |
| `βόλος.gr` | `xn--nxasmq6b.gr` | `xn--nxasmm1c.gr` |

`faß.de` and `fass.de` can belong to different people, and that is exactly what makes such a pair useful for phishing. A tool that follows IDNA 2003 shows you the records of one domain under the name of the other. `parse_name()` in `resolver.py` follows IDNA 2008. It falls back to IDNA 2003 only for names that the newer standard rejects, such as emoji, and refuses a name that would turn into a different domain on the way.

## DNS Privacy Issues

Every DNS query is visible to:
1. Your ISP's DNS resolver
2. Authoritative nameservers
3. Any intermediate network

This reveals browsing history. Solutions:
- **DNS over HTTPS (DoH)**: Encrypts queries in HTTPS
- **DNS over TLS (DoT)**: Encrypts queries in TLS
- **DNSCrypt**: Encrypts and authenticates

This tool doesn't implement encryption but uses standard UDP port 53 queries.

## Time-to-Live (TTL) Security

TTL controls how long a resolver may cache a record. The table shows it in days, hours, minutes, or seconds (`format_ttl()` in `output.py`). Low TTL means:
- More queries hitting authoritative servers
- Faster propagation of changes
- Less opportunity for stale poisoned caches

High TTL means:
- Reduced load on DNS infrastructure
- Slower incident response
- Poisoned records persist longer

Attackers can set low TTLs on malicious domains to evade blacklists.

## DNSSEC Validation

DNSSEC adds cryptographic signatures to DNS records. Each zone signs its records with a private key. Resolvers verify signatures using public keys.

**Chain of trust:**
1. Root zone signs `.com` public key
2. `.com` signs `example.com` public key
3. `example.com` signs its own records

The WHOIS command shows DNSSEC status (`lookup_whois()` in `whois_lookup.py`):
```python
result.dnssec = first_value(w, "dnssec")
```

A reply can hold the field twice, once from the registry and once from the registrar. `first_value()` takes the first one, which is the registry's: the registry runs the TLD zone, so it knows whether the delegation is really signed.

## Error Responses and Their Meanings

These five outcomes mean different things, so `lookup()` in `resolver.py` keeps them apart:

**NXDOMAIN**: Domain doesn't exist
- Could indicate typosquatting attempts
- Useful for detecting malware C2 using DGA (domain generation algorithms)
- Reported once as an error, because it is about the name and not about one record type
- For an alias, it is about the end of the CNAME chain. The alias itself is still there, so the error says that the CNAME target does not exist and names the target. This is the sign of a possible subdomain takeover: whoever gets hold of the target decides what the alias shows

**NOERROR with empty answer** (called NODATA): Domain exists but no record of that type
- Often normal, for example a domain without IPv6
- Can also indicate misconfiguration or incomplete setup
- The only outcome that is shown as "No records found"

**Referral**: Server answers nothing itself and names other servers
- Normal for root and TLD servers. A resolver follows it for you, and `trace` shows each one
- You get one if you point `--server` at such a server, for example at `198.41.0.4`
- Has no return code of its own. NS records without an SOA record give it away (`is_referral()` in `resolver.py`)
- Reported as an error with the record type

**SERVFAIL**: Server encountered error processing query
- Could indicate DNSSEC validation failure
- Might suggest DNS server under attack
- Reported as an error with the record type and the server that gave up

**Timeout**: No response received
- Network issues
- Firewall blocking
- DNS server overloaded or down
- Reported as an error with the time spent and each attempt

A referral, SERVFAIL, and a timeout say nothing about the domain. A tool that prints "no records" for them states something it does not know, and a script that trusts it could, for example, conclude that a phishing domain is already gone.

## Async Operations and Performance

DNS queries are I/O-bound. The tool uses `asyncio` for concurrency (`lookup()` in `resolver.py`):
```python
tasks = [query_record_type(name, rt, resolver) for rt in record_types]
query_results = await asyncio.gather(*tasks, return_exceptions=True)
```

This queries all record types simultaneously instead of sequentially. For 7 record types with 50ms latency each:
- Sequential: 350ms
- Concurrent: 50ms

The batch command applies this to multiple domains (`batch_lookup()` in `resolver.py`), with at most 100 queries in flight. Each query needs its own socket, and an operating system only lets a process open so many.

## Common Mistakes and Misconceptions

**Mistake 1: Trusting DNS responses**
DNS has no built-in authentication. Without DNSSEC, responses could be forged.

**Mistake 2: Hardcoding IP addresses to avoid DNS**
IPs change. Cloud services use dynamic IPs. DNS provides flexibility.

**Mistake 3: Ignoring reverse DNS**
PTR records help validate server identity. Their absence is suspicious.

**Mistake 4: Not monitoring DNS queries**
DNS query logs reveal reconnaissance, data exfiltration, and C2 traffic.

**Mistake 5: Caching too aggressively**
Stale DNS data can persist long after infrastructure changes.

## Industry Standards and References

**OWASP Web Security Testing Guide (v4.2):**
- WSTG-INFO-04, Enumerate Applications on Webserver: uses zone transfers and PTR lookups to find more hosts
- WSTG-CONF-10, Test for Subdomain Takeover: looks for DNS records that point to a service nobody owns any more

**MITRE ATT&CK Techniques:**
- T1071.004: DNS tunneling for command and control
- T1590.002: DNS reconnaissance
- T1584.002: Compromise DNS infrastructure

**RFCs to Study:**
- RFC 1035: DNS specification
- RFC 5890-5891: International domain names (IDNA 2008)
- RFC 4033-4035: DNSSEC
- RFC 7858: DNS over TLS
- RFC 8484: DNS over HTTPS

Next, see `02-ARCHITECTURE.md` for how this tool implements these concepts in code.
