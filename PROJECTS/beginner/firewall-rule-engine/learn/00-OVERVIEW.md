<!-- © AngelaMos | 2026 | 00-OVERVIEW.md -->

# Firewall Rule Engine

## What This Is

A CLI tool called `fwrule` that parses iptables and nftables rulesets, detects conflicts between rules (shadowing, contradictions, duplicates), suggests performance and security optimizations, and generates hardened rulesets from scratch. It reads raw ruleset files, runs pairwise analysis across every rule in each chain, and outputs findings with severity ratings and fix suggestions. Written in V.

## Why This Matters

Firewall misconfigurations are behind a significant percentage of cloud breaches, and the problem is almost always the same: someone wrote rules that look correct on paper but interact in ways they did not expect.

The Capital One breach in 2019 happened because a WAF was misconfigured, allowing an attacker to perform SSRF against the EC2 metadata service and exfiltrate 100 million customer records from S3. The IAM role of that WAF had far more permissions than it needed, and nobody caught it. The company paid $80 million in fines and $190 million in settlements.

Rules that are too open are common enough that AWS looks for them: its Trusted Advisor raises a red alert for every security group that opens SSH, MySQL, or PostgreSQL to 0.0.0.0/0. The Imperva breach disclosed in 2019 traced back to an AWS API key exposed through a misconfigured internal instance that should have been firewalled off. When the National Security Agency published its guidance on IPsec VPNs in 2020 (U/OO/148259-20), the first recommendation was to limit which ports, protocols, and addresses can reach the VPN gateway.

Three concrete scenarios where this tool applies:

1. **Shadowed rules**: You add `-A INPUT -p tcp --dport 80 -j ACCEPT` early in your chain, then later add a more specific rule to block a known malicious subnet on port 80. The specific rule never fires because the broad ACCEPT catches everything first. Nothing warns you, because each of the two rules is valid on its own.

2. **Missing connection tracking**: A ruleset allows SSH on port 22 but has no `ESTABLISHED,RELATED` rule near the top. Every packet in every existing TCP session has to traverse the entire chain instead of matching immediately. On a busy server, this means thousands of unnecessary rule evaluations per second.

3. **No rate limiting on SSH**: Port 22 is open with a plain ACCEPT. An attacker runs hydra or medusa against it with thousands of password attempts per minute. A rate limit of 3/minute with burst 5 would have made brute force impractical.

## What You'll Learn

**Security Concepts:**
- How netfilter processes packets through tables and chains (filter, nat, mangle, raw)
- The difference between iptables (legacy userspace tool) and nftables (its replacement since Linux 3.13)
- Rule evaluation order and why position in the chain determines behavior
- Connection tracking (conntrack) and stateful firewalling with NEW, ESTABLISHED, RELATED, INVALID states
- Default-deny policies vs default-accept, and why the distinction matters

**Technical Skills:**
- The V programming language (syntax, modules, option types, tagged unions, flag enums)
- Parsing domain-specific languages (tokenizing iptables flags, parsing nftables block structure)
- Pairwise conflict detection: checking every rule pair for superset/subset relationships on IPs, ports, and protocols
- CIDR math: converting IP addresses to 32-bit integers and comparing network prefixes with bit shifts

**Tools:**
- `v fmt` for code formatting (V's built-in formatter, similar to gofmt)
- `v test` for running the test suite
- `just` command runner for build, test, format, and smoke test recipes

## Prerequisites

### Required

- Basic networking knowledge: TCP/IP, what ports are, what a firewall does
- Command line familiarity: navigating directories, running commands, reading terminal output
- Any programming language experience: if you can read C, Go, or Python, V will make sense immediately

### Tools

- **V 0.5.1 or newer** (the install script brings it if you do not have it, except on older systems, see [Common Issues](#common-issues))
- **just** command runner (optional but makes everything easier)

### Helpful But Not Required

- Linux system administration experience
- Hands-on work with iptables or nftables
- Familiarity with CIDR notation and subnet masks

## Quick Start

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/beginner/firewall-rule-engine

./install.sh

fwrule analyze testdata/iptables_conflicts.rules
```

The terminal you installed from may not find `fwrule` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before the second command.

The `analyze` command parses the ruleset and reports three conflicts:

- **Rules 5 and 6 are duplicates.** Both accept TCP port 80 from anywhere.
- **Rules 7 and 8 contradict each other.** Rule 7 accepts port 443 from 192.168.1.0/24. Rule 8 drops it from 192.168.0.0/16, which contains that network.
- **Rule 4 is redundant.** It accepts SSH from 10.0.0.0/8, but rule 3 already accepts SSH from anywhere.

A rule number is the position in the list of rules, the same number that `fwrule load` prints in the first column. It is not a line number of the file. Below the conflicts come suggestions, for example a rate limit for SSH.

Try a few more commands:

```bash
fwrule load testdata/nftables_basic.rules

fwrule harden -s ssh,http,https -f nftables

fwrule export testdata/iptables_basic.rules -f nftables

fwrule diff testdata/iptables_basic.rules testdata/nftables_basic.rules
```

To look at the firewall of the machine you are on, pipe its rules in. `-` stands for standard input:

```bash
sudo iptables-save | fwrule analyze -

sudo nft list ruleset | fwrule analyze -
```

## Project Structure

```
firewall-rule-engine/
├── src/
│   ├── main.v                  CLI entry point, subcommand dispatch
│   ├── cli_test.v              Tests that start the compiled program
│   ├── roundtrip_test.v        End-to-end tests: ruleset text in, findings and exports out
│   ├── config/
│   │   └── config.v            Constants: ports, CIDR ranges, rate limits, service maps
│   ├── models/
│   │   └── models.v            Core types: Rule, Chain, Ruleset, Finding, NetworkAddr, PortSpec
│   ├── parser/
│   │   ├── common.v            Shared parsing: protocols, actions, CIDR, port specs
│   │   ├── iptables.v          iptables-save format tokenizer and rule parser
│   │   ├── nftables.v          nftables block-structured format parser
│   │   └── parser_test.v       Parser test suite
│   ├── analyzer/
│   │   ├── conflict.v          Pairwise analysis: shadows, contradictions, duplicates
│   │   ├── optimizer.v         Optimization: default accept, port merging, missing conntrack
│   │   └── analyzer_test.v     Analyzer test suite
│   ├── generator/
│   │   ├── generator.v         Hardened ruleset generation
│   │   ├── export.v            Format conversion between iptables and nftables
│   │   └── generator_test.v    Generator test suite
│   └── display/
│       └── display.v           Terminal output: tables, colored findings, diffs
├── testdata/
│   ├── iptables_basic.rules    Clean iptables ruleset
│   ├── iptables_complex.rules  Larger iptables ruleset with NAT and multiple tables
│   ├── iptables_conflicts.rules Intentionally broken rules for testing conflict detection
│   ├── nftables_basic.rules    Clean nftables ruleset
│   ├── nftables_complex.rules  Larger nftables ruleset
│   └── nftables_conflicts.rules Intentionally broken nftables rules
├── learn/                      You are here
├── install.sh                  One-command setup (installs V if needed, builds, installs)
├── Justfile                    Build/test/format/smoke-test recipes
├── v.mod                       V module metadata
└── LICENSE
```

## Next Steps

1. [01-CONCEPTS.md](./01-CONCEPTS.md) - Netfilter architecture, iptables vs nftables, chain evaluation, connection tracking
2. [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) - How the parser, analyzer, and generator modules interact, data flow from raw text to findings
3. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) - Code walkthrough: tokenization, CIDR math, pairwise conflict detection, hardened ruleset generation
4. [04-CHALLENGES.md](./04-CHALLENGES.md) - Extensions: IPv6 support, live system import, firewalld/ufw parsing, rule visualization

## Common Issues

**`v: command not found` after cloning**

Run `./install.sh`. It downloads the V 0.5.1 release for Linux or macOS, compares it with the checksum in the script, unpacks it into `~/.local/share/vlang-0.5.1`, and links `v` into `~/.local/bin`. If `unzip` or a C compiler is missing, it installs that through your package manager. If you already ran it and still get the error, open a new terminal.

**`the V 0.5.1 release does not run here` on an older system**

The release needs glibc 2.34 or newer. Debian 12 and Ubuntu 22.04 have that, the versions before them do not. Build V from source, which takes a few minutes and about 3 GB of memory:
```bash
sudo apt-get install git make gcc libc6-dev
git clone --depth 1 https://github.com/vlang/v ~/v
make -C ~/v
sudo ~/v/v symlink
```
The last command puts `v` on your PATH. Then run `./install.sh` again.

**`undefined symbol` from V on Alpine**

The releases of V are made for glibc, and Alpine uses musl instead. `install.sh` adds the small package `gcompat` there, which lets V start. Without `-prod`, V also links a garbage collector that comes with the release and needs glibc. The recipes in the Justfile leave it out. Do the same when you call `v` yourself:
```bash
mkdir -p bin && v -gc none -o bin/fwrule src/
```

**`could not install gcompat` on Alpine**

`install.sh` could not become root, or it could not reach the package server. Run `apk add gcompat` as root, then `./install.sh` again.

**`V has no release for systems without glibc`**

You have a system with musl other than Alpine. Build V from source with the commands above. They need git, make, a C compiler with the C headers, and the library gc.

**Tests fail with import errors**

Run tests from the project root, not from inside `src/`:
```bash
v test src/
```
V resolves module imports relative to the project root. Running `v test` from inside a subdirectory breaks the import paths.

**`v fmt` reports formatting errors**

Run the formatter in write mode to fix them automatically:
```bash
v fmt -w src/
```
Or use `just fmt` which does the same thing. To check without modifying files, use `just fmt-check`.

**Binary not found after install**

The install script puts the binary at `~/.local/bin/fwrule` and adds that directory to your PATH. A terminal that was already open does not know about it yet, so open a new one, or run the binary directly:
```bash
~/.local/bin/fwrule analyze testdata/iptables_conflicts.rules
```
