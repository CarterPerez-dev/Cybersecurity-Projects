```toml
██╗   ██╗███████╗██╗    ██╗██████╗ ██╗   ██╗██╗     ███████╗
██║   ██║██╔════╝██║    ██║██╔══██╗██║   ██║██║     ██╔════╝
██║   ██║█████╗  ██║ █╗ ██║██████╔╝██║   ██║██║     █████╗
╚██╗ ██╔╝██╔══╝  ██║███╗██║██╔══██╗██║   ██║██║     ██╔══╝
 ╚████╔╝ ██║     ╚███╔███╔╝██║  ██║╚██████╔╝███████╗███████╗
  ╚═══╝  ╚═╝      ╚══╝╚══╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚══════╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2319-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/firewall-rule-engine)
[![V](https://img.shields.io/badge/V-0.5.1-5D87BF?style=flat&logo=v&logoColor=white)](https://vlang.io)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)

> Firewall rule parser, conflict detector, optimizer, and hardened ruleset generator for iptables and nftables.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Parse iptables-save and nft list ruleset formats into a unified rule model
- Detect shadowed rules, contradictions, duplicates, and redundant entries
- Suggest optimizations: default-accept chains, port merging, rule reordering, missing rate limits, missing conntrack
- Generate hardened rulesets with default-deny, anti-spoofing, connection tracking, and rate limits for ping and for each SSH client
- Export rulesets between iptables and nftables formats, and refuse rules that have no equivalent
- Diff two rulesets to find what changed, including the order of the rules
- Colored terminal output with severity-coded findings

## Quick Start

```bash
./install.sh
fwrule analyze testdata/iptables_conflicts.rules
```

The terminal you installed from may not find `fwrule` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before the second command.

On Fedora, Arch, openSUSE, Debian from 12 on and Ubuntu from 22.04 on, `install.sh` needs nothing in advance. On Alpine it needs bash, so run `apk add bash` as root there first. The script brings the V compiler if you have none or an older one, or if the build with yours fails. It installs a C compiler and `unzip` if they are missing.

On an older Debian or Ubuntu, the release of V does not start. Build V from source there before you run `install.sh`. That takes a few minutes and about 3 GB of memory:

```bash
sudo apt-get install git make gcc libc6-dev
git clone --depth 1 https://github.com/vlang/v ~/v
make -C ~/v
sudo ~/v/v symlink
```

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Commands

| Command | Description |
|---------|-------------|
| `fwrule load <file>` | Parse and display a ruleset in table format |
| `fwrule analyze <file>` | Run conflict detection and optimization analysis |
| `fwrule optimize <file>` | Show optimization suggestions only |
| `fwrule harden [options]` | Generate a hardened ruleset from scratch |
| `fwrule export <file> -f <fmt>` | Convert between iptables and nftables formats |
| `fwrule diff <file1> <file2>` | Compare two rulesets, also across formats |

A file can be the output of `iptables-save` or `nft list ruleset`, or a config file for `nft -f`. Use `-` to read it from standard input, for example `sudo iptables-save | fwrule analyze -`.

The output is colored on a terminal and plain text in a file or a pipe. Set `NO_COLOR=1` to turn colors off everywhere.

### Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Done |
| 1 | The input is not a ruleset `fwrule` can parse |
| 2 | The input cannot be read, or `harden` or `export` cannot write the ruleset |
| 3 | `analyze` found a CRITICAL conflict, or `export` refused a rule |
| 64 | Wrong usage |

### Harden Options

| Flag | Default | Description |
|------|---------|-------------|
| `-s, --services` | `ssh,http,https` | Comma-separated services to allow: `ssh`, `dns`, `http`, `https`, `smtp`, `ntp`, `ftp`, `mysql`, `pg`, `redis` |
| `-i, --iface` | `eth0` | Public-facing network interface |
| `-f, --format` | `iptables` | Output format: `iptables` or `nftables` |

Write the list of services without spaces, or put it in quotes. `harden -s ssh http` is an error, because the shell passes `http` as a separate argument.

`harden` prints the ruleset and nothing else, so you can save it and load it with `iptables-restore` or `nft -f`. Read it first, and keep a second session open when you load it over SSH.

- SSH is limited to 3 new connections per minute and source address, with a burst of 5.
- The iptables form covers IPv4 only. The nftables form covers IPv6 too.
- Loading the nftables form replaces the table `inet filter`, including any rules of yours in it. Other tables stay as they are.

### Export Options

| Flag | Default | Description |
|------|---------|-------------|
| `-f, --format` | `nftables` | Target format: `iptables` or `nftables` |

`export` either prints a ruleset that treats packets the same way or prints nothing. If a rule uses a match that has no equivalent, such as `-m iprange` or `ip saddr @blocklist`, the command names the line on stderr and exits with code 3. It also refuses:

- a rate limit ahead of other conditions, because it counts packets that the rest of the rule does not match
- a file with an `include` or a `define` outside of a chain, because `fwrule` does not follow it and would lose what it adds
- two nftables chains that need the same iptables chain, and an nftables table with `flags dormant`, when the target is iptables

An iptables file covers IPv4 only. Converting an `inet` table prints a note that IPv6 is not filtered by the result, and tables such as `ip6` or `bridge` are left out with a note that names them.

`load` and `analyze` accept all of these files. A rule with a condition `fwrule` does not model never counts as covering another rule, and the summary lists it as `Partial`. A line that was not read or not followed is reported on stderr.

## Examples

```bash
fwrule load testdata/iptables_basic.rules

fwrule analyze testdata/iptables_conflicts.rules

sudo nft list ruleset | fwrule analyze -

fwrule harden -s ssh,http,https,dns -f nftables

fwrule harden -s ssh,https -f nftables > hardened.nft

fwrule export testdata/iptables_basic.rules -f nftables

fwrule diff testdata/iptables_basic.rules testdata/nftables_basic.rules
```

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | Firewall theory, netfilter, and real-world breaches |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design, module layout, and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough with file references |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |

## License

AGPL 3.0
