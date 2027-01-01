```regex
 ██████╗██╗███████╗ █████╗ ██╗   ██╗██████╗ ██╗████████╗
██╔════╝██║██╔════╝██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
██║     ██║███████╗███████║██║   ██║██║  ██║██║   ██║
██║     ██║╚════██║██╔══██║██║   ██║██║  ██║██║   ██║
╚██████╗██║███████║██║  ██║╚██████╔╝██████╔╝██║   ██║
 ╚═════╝╚═╝╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2321-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/linux-cis-hardening-auditor)
[![Bash](https://img.shields.io/badge/Bash-4.2%2B-4EAA25?style=flat&logo=gnubash&logoColor=white)](https://www.gnu.org/software/bash/)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)

> CIS Benchmark compliance auditor for Linux systems with scored reporting, baseline comparison, and remediation guidance.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Audit Debian and Ubuntu systems against 109 controls that are mapped to the CIS Debian Linux 12 Benchmark v1.1.0
- Check filesystem hardening, services, network parameters, logging, SSH, and user accounts
- Generate scored reports in terminal, JSON, or HTML format, with the evidence behind each result
- Compare results against a saved baseline to detect regressions and improvements
- Provide specific remediation commands for every failed control
- Support Level 1 and Level 2 benchmark profiles
- Run in test mode against mock fixtures without root access

## Quick Start

```bash
./install.sh
sudo cisaudit
```

`install.sh` copies the tool to `/usr/local/lib/cisaudit` and links `/usr/local/bin/cisaudit` to it. It uses sudo, or doas where there is no sudo, only when `/usr/local` is not writable. The installed copy does not follow changes in the clone, so run `install.sh` again after an update.

If `sudo` answers `command not found`, it does not search `/usr/local/bin`. That is so on openSUSE, Kali, Debian testing, Rocky Linux, and others. Write `sudo "$(command -v cisaudit)"` there instead of `sudo cisaudit`.

Set `PREFIX` to install somewhere else:

```bash
PREFIX="$HOME/.local" ./install.sh
sudo ~/.local/bin/cisaudit
```

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Commands

| Command | Description |
|---------|-------------|
| `sudo cisaudit` | Run full audit with terminal output |
| `sudo cisaudit -l 1` | Audit Level 1 controls only |
| `sudo cisaudit -f json -o report.json` | Generate JSON report |
| `sudo cisaudit -f html -o report.html` | Generate HTML report |
| `sudo cisaudit -c 5` | Audit only Section 5 (Access/Auth) |
| `cisaudit --list-controls` | List all 109 controls with their CIS numbers |
| `sudo cisaudit -s baseline.json` | Save current results as baseline |
| `sudo cisaudit -b baseline.json` | Compare against a previous baseline |
| `cisaudit -t testdata/fixtures` | Run against test fixtures (no root needed) |

### Options

| Flag | Default | Description |
|------|---------|-------------|
| `-l, --level` | `all` | Benchmark level: `1`, `2` (includes Level 1), or `all` |
| `-f, --format` | `terminal` | Output format: `terminal`, `json`, `html` |
| `-o, --output` | stdout | Write report to file |
| `-c, --categories` | `all` | Categories to audit: `1,2,3,4,5,6` |
| `-b, --baseline` | none | Compare with the results saved in this file |
| `-s, --save-baseline` | none | Save the results to this file |
| `-t, --test-root` | `/` | System root for testing |
| `--threshold` | `0` | Minimum pass % to exit 0, such as `80` or `92.5` |
| `-q, --quiet` | off | Suppress progress output |

The exit code is `0` when the score reaches the threshold, `1` when it is below the threshold or the audit cannot finish, and `2` when an option or its value is not valid. A baseline that is missing or holds no results also ends with `2`, before the audit starts.

`-b` and `-s` can name the same file. The comparison comes first, so each run is compared with the one before it. The comparison goes to stdout, or to stderr when a JSON or HTML report is on stdout.

### Scores

A score is the share of PASS among the PASS and FAIL results. WARN and SKIP do not change it. Five controls (1.3.1, 1.3.2, 2.2.3, 3.4.1, and 4.2.4) are marked as not scored. They appear in the report and in the counts, but do not change a score either.

### Applying the fixes

Each failed control comes with a command that fixes it. Read it first, then run it as root.

- `CHANGE_ME` stands for something only you can decide, such as the account that may log in over SSH. A command that still contains it stops without changing anything.
- The fix for 1.1.8 changes nothing on a machine that needs vfat: one that was booted with UEFI, or one with a vfat filesystem that is mounted or listed in `/etc/fstab`. Without vfat, a UEFI machine cannot mount its EFI partition, and the next boot ends in emergency mode. Leave the control open there.
- The fixes for 5.2.2 and 5.2.8 limit who can log in over SSH. Make sure that a named account can log in and use `sudo` before you close your session.
- The fix for 3.3.2 allows loopback traffic, established connections, and the ports `sshd` listens on, then drops everything else. It asks `sshd -T` for the ports and changes nothing when that fails. Add a rule for every other service first, and for the SSH port if `ssh.socket` or `/etc/default/ssh` sets it, because `sshd -T` does not know about those.
- Rules added with `iptables` are lost at the next boot. The `iptables-persistent` package can save them.
- The fixes for kernel parameters (1.5.1, 1.5.2, 3.1.x, and 3.2.x) write to `/etc/sysctl.d/zz-cisaudit.conf`, which is read after `/etc/sysctl.conf` at boot. A line for a single interface in another file, such as `net.ipv6.conf.eth0.accept_ra = 1`, still wins over it, so remove that line yourself.
- 4.1.3 and 4.1.4 change the kernel command line, which takes effect at the next boot.

### Limits

- Run it as root. Without root, a control is reported as SKIP when it needs a file that you cannot read.
- With `-t`, controls that need the running system are reported as SKIP. This includes file ownership and permissions, because a copied tree carries those of whoever made the copy.
- The firewall controls read IPv4 rules through `iptables`. IPv6 rules are not checked.

## Controls

| # | Section | Controls |
|---|---------|----------|
| 1 | Initial Setup | 20 |
| 2 | Services | 18 |
| 3 | Network Configuration | 20 |
| 4 | Logging and Auditing | 18 |
| 5 | Access, Authentication and Authorization | 23 |
| 6 | System Maintenance | 10 |
| | **Total** | **109** |

The sections and control IDs are cisaudit's own. Every report shows the number of the matching recommendation in the CIS Debian Linux 12 Benchmark v1.1.0 next to the ID. Control 5.2.8, for example, is recommendation 5.1.20 there. Six controls have no counterpart in that benchmark, and the benchmark has many recommendations that cisaudit does not check, so a report does not replace a full CIS assessment.

## Examples

```bash
sudo cisaudit -l 1 -f json -o report.json

sudo cisaudit -c 3,5 -f terminal

sudo cisaudit -s baselines/latest.json
sudo cisaudit -b baselines/latest.json -s baselines/latest.json

cisaudit -t testdata/fixtures -f json | python3 -m json.tool
```

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | CIS benchmarks, real breaches, and compliance frameworks |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design, module layout, and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough with file references |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |

## License

AGPL 3.0
