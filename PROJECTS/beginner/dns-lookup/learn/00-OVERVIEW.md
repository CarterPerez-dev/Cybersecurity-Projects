# DNS Lookup Tool - Project Overview

## What This Project Does

This is a professional DNS reconnaissance tool built as a command-line application. It performs DNS queries, reverse lookups, resolution tracing, and WHOIS information gathering. The tool is designed for network analysis, security research, and learning how DNS infrastructure works at a technical level.

Unlike simple `dig` or `nslookup` wrappers, this project implements concurrent async DNS queries, resolution path tracing from root servers, and structured output formatting suitable for both human analysis and automated processing.

## Core Capabilities

**DNS Record Queries** (`query()` in `dnslookup/cli.py`)
- Query multiple record types simultaneously (A, AAAA, MX, NS, TXT, CNAME, SOA)
- Custom DNS server selection by IP address
- Configurable timeouts
- JSON output for parsing

**Reverse DNS Lookups** (`reverse()` in `dnslookup/cli.py`)
- IPv4 and IPv6 PTR record resolution
- Useful for identifying server ownership and detecting hosting patterns

**DNS Trace** (`trace()` in `dnslookup/cli.py`)
- Traces complete resolution path from root servers through TLD to authoritative nameservers
- Visualizes DNS delegation hierarchy
- Shows every server that was asked at each step, including the ones that failed
- Follows a CNAME into its own zone and warns when an answer is not authoritative

**Batch Operations** (`batch()` in `dnslookup/cli.py`)
- Process hundreds of domains from a file
- Concurrent async queries for speed, with at most 100 in flight
- Results export to JSON

**WHOIS Lookups** (`whois()` in `dnslookup/cli.py`)
- Domain registration details
- Registrar information, creation dates, expiration dates
- Name server information
- Asks over RDAP, the successor of WHOIS, and over WHOIS where a registry has no RDAP

## Why This Matters for Security

DNS is a fundamental attack surface. This tool teaches:

1. **Reconnaissance Techniques**: How attackers enumerate infrastructure
2. **DNS Architecture**: Understanding delegation makes spoofing and hijacking clearer
3. **Information Leakage**: What data DNS exposes about your infrastructure
4. **Attack Detection**: Recognizing unusual DNS patterns

Real incidents this knowledge applies to:
- **Dyn DDoS Attack (2016)**: Massive DNS infrastructure disruption affected Twitter, Netflix, Reddit
- **Sea Turtle Campaign (2019)**: Nation-state DNS hijacking targeting government agencies (MITRE ATT&CK: T1584.002)
- **DNSpionage (2018)**: DNS hijacking for credential harvesting

## Technical Architecture
```
User Command
    ↓
cli.py (Typer interface)
    ↓
resolver.py (dnspython async wrapper)
    ↓
DNS Protocol Operations
    ↓
output.py (Rich formatting)
    ↓
Terminal Display
```

The architecture separates concerns cleanly:
- **CLI layer**: User interaction, argument parsing (`cli.py`)
- **Resolution layer**: DNS protocol operations (`resolver.py`) and domain registrations (`rdap_lookup.py`, `whois_lookup.py`, and `whois_reader.py`)
- **Presentation layer**: Output formatting (`output.py`)

## Learning Path

This project teaches:
1. **DNS Protocol Mechanics**: How queries actually work at the packet level
2. **Async Python**: Using `asyncio` for concurrent network operations
3. **CLI Design**: Building professional command-line tools with Typer
4. **Error Handling**: Network timeouts, NXDOMAIN, SERVFAIL responses
5. **Data Structures**: Modeling DNS records cleanly
6. **Reading Untrusted JSON**: Taking what is usable out of a reply that a stranger wrote
7. **ReDoS in a Dependency**: Putting a limit on patterns that belong to somebody else
8. **Security Mindset**: Thinking like both defender and attacker

## Quick Start Examples
```bash
# Basic query - all record types
dnslookup query example.com

# Specific records with custom DNS server
dnslookup query example.com --type A,MX --server 8.8.8.8

# Trace resolution path (shows DNS hierarchy)
dnslookup trace example.com

# Reverse lookup to find hostname
dnslookup reverse 8.8.8.8

# Who registered a domain, and until when
dnslookup whois example.com

# Batch reconnaissance
echo "example.com" > domains.txt
echo "example.org" >> domains.txt
dnslookup batch domains.txt --output results.json
```

## Key Files to Understand

| File | Purpose | Lines of Code |
|------|---------|---------------|
| `resolver.py` | Core DNS logic | ~600 |
| `cli.py` | Command interface | ~550 |
| `output.py` | Terminal formatting | ~500 |
| `rdap_lookup.py` | Registration lookup over RDAP | ~550 |
| `whois_lookup.py` | WHOIS operations and the output of both | ~450 |
| `whois_reader.py` | Reading of a WHOIS reply in a process that can be stopped | ~150 |

## Security Features

- **No cache of its own**: Every run asks again, and nothing that you look up is stored. The resolver it asks can still answer from its cache, and only `trace` goes to the zone's own servers. The one file kept is IANA's public list of RDAP servers
- **Custom nameserver support**: Test against specific DNS servers, even if the system has no working one
- **Timeout controls**: Prevents hanging on unresponsive servers
- **Error transparency**: Shows exactly what failed and why, and exits with a non-zero code
- **Untrusted text stays text**: Records and registration data are shown as they are. They are never read as markup, and a control character is shown as its escape code instead of being sent to the terminal
- **The name you typed**: International names are encoded the way browsers do it, so a lookalike domain is not confused with the original

## What You'll Build On

After mastering this project, you'll be ready for:
- DNS tunnel detection systems
- Custom DNS servers with security monitoring
- Automated subdomain enumeration tools
- DNS-based threat intelligence gathering

## Real World Applications

This exact functionality is used in:
- **Penetration Testing**: Initial reconnaissance phase
- **Incident Response**: Investigating suspicious domains
- **Threat Hunting**: Tracking C2 infrastructure
- **Infrastructure Monitoring**: Validating DNS configurations
- **Security Research**: Analyzing DNS patterns

## Attack Vectors This Tool Helps Understand

1. **DNS Reconnaissance** (MITRE T1590.002): Information gathering attackers perform
2. **DNS Tunneling**: Exfiltrating data through DNS queries
3. **DNS Cache Poisoning**: How spoofed responses could redirect traffic
4. **Subdomain Enumeration**: Finding hidden infrastructure
5. **DNS Amplification**: How DNS can be weaponized for DDoS

Next, dive into `01-CONCEPTS.md` to understand the DNS protocol fundamentals this tool leverages.
