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
   - This tool keeps no DNS answer between two runs. `query`, `reverse`, and `batch` ask a resolver that does have a cache, so what they show can be as old as the TTL. `trace` asks the zone's own servers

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

`faß.de` and `fass.de` can belong to different people, and that is exactly what makes such a pair useful for phishing. A tool that follows IDNA 2003 shows you the records of one domain under the name of the other. `parse_name()` in `resolver.py` follows IDNA 2008.

Before a browser encodes a name, it brings it into its usual form, by rules that are called [UTS 46](https://www.unicode.org/reports/tr46/). `BÜCHER.de` with capital letters is the same domain as `bücher.de`, and so is `ｂücher.de` with the wide `ｂ` of a Japanese keyboard. A sign that stands for letters or digits is taken for these: `™` becomes `tm`, and `²` becomes `2`. An invisible character, such as the soft hyphen that web pages put between syllables, is left out. The tool does the same, so it asks for the domain that you would get to if you put the name into a browser.

**Names that IDNA 2008 rejects:** After this step, the standard allows letters and digits, and almost nothing else. It rejects about 10,000 characters wherever they stand, and emoji are among them. Domains with emoji exist all the same. Samoa registers them under `.ws` and Laos under `.la` ([SAC095](https://www.icann.org/en/system/files/files/sac-095-en.pdf)). Browsers open them, because UTS 46 leaves most of the rejected signs as they are: emoji, but also others such as `√` or `¶`. So the tool sends a name with such signs too. That is safe, because a name that goes out as it was typed cannot lead to another domain.

Several hundred of the other rejected signs would turn into something that is no letter or digit either. `½` becomes `1⁄2`, and a no-break space becomes an ordinary one. A browser may still ask for the result, although it is no longer what you see on the screen. The tool refuses such a name and tells you why:
```
IDNA processing exception: '½' would turn into '1⁄2'
```

The remaining 200 or so are forbidden by UTS 46 itself, so no browser asks for them. The `…` that some editors make of three dots is one of them. The error then names the character:
```
IDNA processing exception: Codepoint U+2026 not allowed at position 2 in 'a…b'
```

In a part of a name that has an emoji in it, the tool is stricter than a browser as well. Nothing may change there except that a capital letter becomes a small one and an invisible character is left out. So `tm` for `™` is fine in an ordinary name and not next to an emoji, where IDNA 2008 has no say in what comes out.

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

The `whois` command is different. RDAP goes over HTTPS, so a network on the way sees which server is asked but not for which domain. Where only WHOIS is left, the domain is sent as plain text. If you give it an IP address, it first needs the host name, and that is an ordinary DNS query.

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

## WHOIS and RDAP

DNS tells you where a domain points. It does not tell you who is behind it. That is in the registration: when the domain was registered and until when, through which company, and sometimes for whom. A phishing domain is often only a few days old, and the company that sold it can take it down.

Two parties keep this data. The **registry** runs an ending such as `.com` and has an entry for every domain below it. The **registrar** is the shop that sold the domain, and it knows the customer.

**WHOIS** (RFC 3912) is the old way to ask them. The client opens a TCP connection to port 43, sends the domain as a line of text, and gets text back. **RDAP** (RFC 9082 and 9083) is its successor. The client loads an address such as `https://rdap.nominet.uk/uk/domain/bbc.co.uk`, and gets JSON back.

| | WHOIS | RDAP |
|---|-------|------|
| Transport | Plain text over TCP port 43 | HTTPS |
| Form of the reply | Up to each registry | JSON with the same field names everywhere |
| No record of the domain | A sentence in the reply | Status code 404 |
| Too many requests | A sentence in the reply, or an empty one | Status code 429, which can say how long to wait |
| Finding the server | Built into the client, or asked for at `whois.iana.org` | A list that IANA publishes (RFC 9224) |
| Letters outside ASCII | No way to say how they are encoded | UTF-8 |

Since 28 January 2025, ICANN treats RDAP and no longer WHOIS as the source for generic endings such as `.com` and `.dev`. For `.dev` and `.uk`, IANA does not name a WHOIS server any more. Each country decides for itself, though, and some have no RDAP server in IANA's list yet. In December 2026, `.de` and `.io` were among them. So a tool needs both.

### Why RDAP Is Asked First

Many endings still have both services, and `lookup_registration()` in `rdap_lookup.py` has to start with one of them. It starts with RDAP for three reasons.

**1. Nothing has to be guessed.** `python-whois` searches the text of a WHOIS reply with patterns. The one for the status of a `.fr` domain is `status: *(.+)`. The reply for `orange.fr` has these two lines, and the pattern matches both:
```
eppstatus:                     serverUpdateProhibited
eligstatus:                    not identified
```
The first line is about the domain. The second one is further down and is about a contact. Over WHOIS, the domain therefore has the status `not identified`. In RDAP each contact is an object with a status of its own, and the two cannot be mixed up.

**2. "No record" and "not now" are told apart.** An RDAP server that has no record of a domain answers with 404, and one that has had too many requests answers with 429 (RFC 7480). WHOIS has no such signal. Both are a sentence in the reply, and every registry words it differently.

**3. Nobody on the way can read or change the answer.** The RFC for WHOIS says about its own protocol that it "lacks mechanisms for access control, integrity, and confidentiality".

WHOIS takes over if IANA lists no RDAP server for the ending, and if the server is silent, broken, or refuses to answer. It does not take over after a 404 from an RDAP server. That is an answer, and asking the same registry again in another way could only blur it.

### What It Costs to Ask RDAP First

A registrar decides for each of the two services what it hides, and it can hide an owner in RDAP that it still names over WHOIS. `apple.com` is such a case. In December 2026, the registrar's WHOIS reply has the line `Registrant Organization: Apple Inc.`, while its RDAP record leaves the name empty. So `dnslookup whois apple.com` shows no registrant.

It also happens the other way around. For `orange.fr`, the tool finds the owner over RDAP and not over WHOIS.

The tool could ask WHOIS whenever RDAP names no owner, and it does not. An owner who is hidden in one service is usually hidden in the other as well, so most of these lookups would send the domain in plain text and gain nothing. The gain also gets smaller over time, because ICANN no longer requires WHOIS. If the owner matters to you and RDAP does not name one, ask WHOIS yourself. There is a program called `whois` for that. macOS brings it along, and Linux distributions have it as a package.

### What a Missing Record Means

A 404 means that this server has no record of the domain (RFC 7480, section 5.3). It does not mean that the domain does not exist. For `ox.ac.uk`, the tool says:
```
rdap.nominet.uk has no record of ox.ac.uk
```

This is the domain of the University of Oxford. Nominet runs `.uk`, and IANA's list names its server for the whole ending. But names under `ac.uk` are registered with Jisc, which also runs the network of the British universities, and Nominet's server does not have them.

So the error names the server that was asked and claims nothing about the domain. If you want to know whether it exists, ask DNS: `dnslookup query ox.ac.uk --type NS` lists its nameservers. The `whois` command does not do this on its own, because such a query usually ends at the nameservers of the domain itself. If you investigate a phishing site, you may not want its owner to notice you. An RDAP lookup is only seen by the registry and the registrar.

### Registry and Registrar

Many registries do not have the owner of a domain in their records. The one for `.com` never knew them. Its record links to the one that the registrar keeps, and `find_registrant()` in `rdap_lookup.py` follows that link if the owner or the country is missing. A WHOIS reply names the registrar's server instead, and `ask_registrar()` in `whois_lookup.py` follows the same rule. Everything else comes from the registry, because it runs the zone. If the two disagree about the nameservers, the registry is right by definition.

A registrar's server can be down, not know the domain, or refuse to answer because it has had too many requests. Then you see what the registry has, and a warning:
```
Warning: The registrant may be missing or incomplete. rdap.registrar.example gave no usable answer: 429 Too Many Requests, try again in 60 seconds
```

Without it, the result would look exactly like one with a hidden owner, and you would not know that a second try can help.

### Hidden Owners

Since the European privacy law GDPR took effect in 2018, many owners are hidden. That says nothing about a domain. The owner of `google.com` is hidden too. You meet it in two forms:

- The server sends a text such as `REDACTED FOR PRIVACY` in place of the name. The tool shows that text.
- The server leaves the name empty and says so in a separate list (RFC 9537). The tool leaves the row out. This is what you see for `bbc.co.uk`. The registrar of `un.org` sends a single space in place of the name, which counts as empty too.

### Which Part of a Name Was Registered

A registry knows `bbc.co.uk`. It has never heard of `www.bbc.co.uk`, and an honest answer to that name is "not found". So the tool has to find the registered part before it asks.

Counting labels does not work. `www.gov.uk` looks like a subdomain and is a registration of its own, because `gov.uk` is an ending under which the British government registers names. The [Public Suffix List](https://publicsuffix.org) collects all these endings.

### Names That Belong to a Customer

The Public Suffix List has a second part, with domains whose owners give the names below them to their customers. A browser needs it, because the sites of two customers must not share cookies. There are two kinds of these domains:

- **Hosting**: Whoever puts a phishing page on `my-site.pages.dev` has not registered anything. The registration is that of `pages.dev`, which belongs to Cloudflare. Many machines in a cloud have a name of this kind too, and you meet it if you look up their IP address.
- **Registries of their own**: `uk.com` looks like the ending of a country, and it is an ordinary `.com` domain. The company CentralNic registers names below it, for example for a shop at `my-shop.uk.com`. Such a name has an owner and an age of its own, but the registry of `.com` does not have it, and IANA's list has no server for it.

Either way, all that the registry of the ending knows is the domain above. `uk.com` was registered in 1996, and a name below it can be from yesterday. If the tool showed the one under the name of the other without a word, a new phishing site would look 30 years old. So `registered_name()` in `whois_lookup.py` returns both names, the one that can be looked up and the one of the customer, and the result comes with a warning:
```
Warning: This is the registration of uk.com. my-shop.uk.com can belong to somebody else.
```

The names below `pp.ua` are an exception. They have a registry of their own too, but `python-whois` knows its WHOIS server, so the tool can look them up like any other name.

### What an IP Address Leads To

The registries of domains have no entry for an IP address, so the tool looks up its host name. That name is in a PTR record, and the zone of this record belongs to whoever runs the address. Nobody checks what they write into it. An address can call itself `www.google.com` and have nothing to do with Google. So a registration that was found through an address always comes with a warning that names the host:
```
Warning: This is the registration of dns.google. The host name of 8.8.8.8 is dns.google, and whoever runs the address chooses that name.
```

You can check such a name, because only the owner of a domain decides which addresses its names have. `dnslookup query dns.google --type A` lists `8.8.8.8`, so this one is genuine.

If the registry gives no registration, for example because the domain has expired, the warning still names the host. The error alone may not tell you which domain it is about.

Who runs the address itself is known to the registry that gave it out, such as ARIN or RIPE NCC. The tool does not ask those.

## DNSSEC Validation

DNSSEC adds cryptographic signatures to DNS records. Each zone signs its records with a private key. Resolvers verify signatures using public keys.

**Chain of trust:**
1. Root zone signs `.com` public key
2. `.com` signs `example.com` public key
3. `example.com` signs its own records

The `whois` command shows whether the second link of this chain exists. The registry runs the TLD zone, so it knows whether it has signed a key of the domain. An RDAP record has a field for it (`read_dnssec()` in `rdap_lookup.py`):
```python
match record:
    case {"secureDNS": {"delegationSigned": bool(is_signed)}}:
        return WHOIS_DNSSEC[is_signed]
```

`WHOIS_DNSSEC` holds the words that WHOIS has for the two cases, `signedDelegation` and `unsigned`. The record can also have a field `zoneSigned`, which is not about the domain. In the record of `web.dev` it is true, and the domain is not signed.

Over WHOIS, the registrar can send a DNSSEC status as well. `lookup_whois()` in `whois_lookup.py` only reads the one of the registry, because the registry is the one that signs.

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
- RFC 3912: WHOIS
- RFC 7480, 9082, and 9083: RDAP over HTTPS, its queries, and its JSON
- RFC 9224: Finding the RDAP server for an ending
- RFC 9537: Hidden fields in RDAP

Next, see `02-ARCHITECTURE.md` for how this tool implements these concepts in code.
