<!-- © AngelaMos | 2026 | 00-OVERVIEW.md -->

# Linux CIS Hardening Auditor

## What This Is

A command-line tool written entirely in Bash that audits Debian and Ubuntu systems against 109 controls. Each control is mapped to the matching recommendation in the CIS Debian Linux 12 Benchmark v1.1.0, if there is one. The controls cover filesystem hardening, service minimization, network parameters, logging configuration, access controls, and system maintenance. The tool produces scored reports in terminal, JSON, or HTML format, and it can compare results against a saved baseline to track drift over time.

## Why This Matters

A secure setting only helps if it is really in place, and you do not know that until you check.

On December 17, 2019, Citrix announced CVE-2019-19781, a flaw that let attackers run code on its ADC and Gateway appliances without logging in. There was no patch yet, only configuration steps to mitigate it. The first fixed firmware followed on January 19, 2020, and the flaw was exploited in the wild ([CISA alert AA20-020A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-020a)). For a month, the question was whether those steps had been applied to every appliance.

In March 2019, an outsider got access to the data of about 100 million people in the United States and 6 million in Canada at Capital One. The way in was a "configuration vulnerability" that a researcher reported to the company almost four months later ([Capital One](https://www.capitalone.com/digital/facts2019/)). A US regulator fined its banks $80 million for moving to the public cloud without effective risk assessment processes and for not correcting that in time ([OCC](https://www.occ.gov/news-issuances/news-releases/2020/nr-occ-2020-101.html)).

CIS benchmarks turn such settings into a list that can be checked. The Center for Internet Security publishes them for operating systems, databases, cloud platforms, and more. Each recommendation says what to set, why, how to check it, and how to fix it. The PCI DSS names CIS as a source for hardening standards. If an audit gives you 85%, the report also lists the controls behind the other 15%, so you can say what is open and why.

**Real world scenarios where this applies:**
- A SOC analyst needs to verify that newly provisioned servers meet the organization's hardening standard before they go into production
- An incident responder wants to quickly assess whether a compromised host had basic security controls in place when the breach occurred
- A compliance team wants to show at regular intervals that its Linux servers still match the organization's hardening standard

## What You'll Learn

This project teaches you how CIS benchmarks translate from PDF documents into automated compliance checks. By building it yourself, you understand what each control actually verifies at the system level.

**Security Concepts:**
- CIS Benchmark structure: how controls are organized into sections, levels, and scored vs. unscored categories
- Linux system hardening: what kernel parameters, mount options, service states, and file permissions matter and why
- Compliance scoring: how to quantify a system's security posture as a percentage and track it over time
- Defense in depth: how 109 small controls layer together to create a hardened system

**Technical Skills:**
- Bash architecture: building a modular CLI tool with a registry pattern, pluggable check functions, and multiple output formatters
- System inspection: reading /proc, parsing config files, checking systemd service states, and querying sysctl values without external dependencies
- Test fixtures: running compliance checks against mock filesystem trees so tests work without root access or a live system

**Tools and Techniques:**
- `sysctl` and `/proc/sys` for reading kernel parameters
- `modprobe` configuration for disabling kernel modules
- `auditd` rules for tracking security-relevant system calls
- PAM configuration for password policies and account lockout
- `iptables` for verifying firewall default policies

## Prerequisites

**Required knowledge:**
- Comfortable reading and writing Bash scripts (functions, arrays, conditionals, string manipulation)
- Basic Linux administration: you know what `/etc/passwd`, `/etc/ssh/sshd_config`, and `systemctl` do
- Understanding of file permissions (owner, group, mode bits like 644 and 600)

**Tools you'll need:**
- Bash 4.2 or newer (Debian 12 ships 5.2)
- `just` command runner (optional but recommended for running tasks)
- `python3` for the test suite, which uses it to read the JSON reports back
- `shellcheck` for linting (optional, offered during install)

**Helpful but not required:**
- Familiarity with the CIS Benchmark PDF documents (reading them alongside the code makes the controls click faster)
- Experience with `auditd` and PAM configuration

## Quick Start

```bash
cd PROJECTS/beginner/linux-cis-hardening-auditor
./install.sh
sudo cisaudit
```

If `sudo` says `command not found`, it does not search `/usr/local/bin`. That is so on openSUSE, Kali, Debian testing, Rocky Linux, and others. `sudo "$(command -v cisaudit)"` works everywhere.

Expected output: a terminal report showing the CIS ASCII banner, an overall compliance score, a section breakdown table with pass/fail/warn/skip counts and progress bars, and detailed results for each of the 109 controls. Every result other than PASS comes with evidence explaining what was found, and failed controls also with a remediation command.

To run without root access, use the test fixtures:

```bash
cisaudit -t testdata/fixtures -f terminal
```

This runs the full audit against the mock filesystem in `testdata/fixtures/` and produces the same report format. Every control that can be evaluated from config files will produce a result.

## Project Structure

```
linux-cis-hardening-auditor/
├── src/
│   ├── cisaudit.sh              # Entry point: CLI parsing, orchestration
│   ├── lib/
│   │   ├── constants.sh         # Version, colors, status codes, section names
│   │   ├── utils.sh             # Logging, OS detection, file/sysctl helpers
│   │   ├── registry.sh          # Control registration and result recording
│   │   ├── engine.sh            # Score computation per section and level
│   │   ├── report_terminal.sh   # Terminal report with ASCII art and progress bars
│   │   ├── report_json.sh       # Machine-readable JSON report
│   │   ├── report_html.sh       # Standalone HTML report with dark theme
│   │   └── baseline.sh          # Save and diff baselines for drift detection
│   ├── controls/
│   │   └── registry_data.sh     # All 109 control definitions and their CIS numbers
│   └── checks/
│       ├── 00_shared.sh         # Helpers used by more than one section
│       ├── 01_initial_setup.sh  # Filesystem, bootloader, ASLR, core dumps
│       ├── 02_services.sh       # Unnecessary service detection
│       ├── 03_network.sh        # Kernel network params, firewall, protocols
│       ├── 04_logging.sh        # auditd, rsyslog, audit rules
│       ├── 05_access.sh         # cron, SSH configuration
│       ├── 05_access_password.sh # PAM, password policies, account lockout
│       └── 06_maintenance.sh    # File permissions, duplicate UIDs, legacy entries
├── tests/
│   ├── test_runner.sh           # Custom test framework runner
│   ├── test_helpers.sh          # Assertions, temporary test roots, stand-in commands
│   ├── test_remediation.sh      # Applies the printed fixes and runs their checks again
│   └── test_*.sh                # One file per section + registry, engine, reports, baseline, CLI, installer
├── testdata/
│   ├── fixtures/                # Mock filesystem that passes most controls
│   └── fixtures_fail/           # Mock filesystem designed to fail controls
├── install.sh                   # Copies the tool to /usr/local and links the cisaudit command
├── Justfile                     # Command runner for audit, test, lint, baseline
└── learn/                       # You are here
```

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn CIS benchmarks, system hardening principles, and the real breaches that motivated these controls
2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see how the registry pattern, check engine, and report formatters fit together
3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for a function-by-function walkthrough of the core modules
4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas like adding RHEL support, auto-remediation mode, and Ansible playbook generation

## Common Issues

**"cisaudit needs Bash 4.2 or newer" error**
```
cisaudit needs Bash 4.2 or newer (found 3.2.57(1)-release)
```
Solution: macOS ships with Bash 3.2 due to licensing. Install Bash 5 via `brew install bash` and run with `/opt/homebrew/bin/bash src/cisaudit.sh`. The checks also need the GNU versions of `grep`, `sed`, and `stat`, so a Linux machine or container is the easier way.

**Some controls show SKIP on a real system**
Solution: Run the audit with `sudo`. Without root, a control is skipped when it needs a file that you cannot read, and the evidence names that file.

**Some controls show SKIP in test mode**
Solution: Controls that need the running system (file ownership and permissions, firewall rules for open ports, wireless interfaces) skip when using `-t testdata/fixtures`. A copied directory tree carries the owner and permissions of whoever made the copy, so they say nothing about the audited machine. A control also skips when the file it reads is missing from the tree. This is expected. The other controls still produce a result from the files.

**Low score on a real system**
Solution: Most Linux installations are not CIS-hardened out of the box. A Debian 12 container with SSH, cron, auditd, and rsyslog in their default configuration scores 53%. This is normal. Read [Applying the fixes](../README.md#applying-the-fixes), use the remediation commands in the report to harden the system, then re-run the audit.

## Related Projects

If you found this interesting, check out:
- **Firewall Rule Engine** (beginner) - builds the iptables/nftables rule management that controls 3.3.1 to 3.3.5 check for
- **Network Traffic Analyzer** (beginner) - captures and analyzes the traffic that the controls in Section 3 are designed to restrict
