# Sentinel - Systemd Persistence Scanner

## What This Is

A single-binary CLI tool that scans a Linux system for persistence mechanisms across 17 scanner modules: systemd units, cron jobs, shell profiles, SSH configuration, LD_PRELOAD hijacking, kernel modules, udev rules, init.d scripts, XDG autostart, at jobs, MOTD scripts, PAM configuration, sshrc login scripts, logrotate hooks, systemd generators, bash completion scripts, and network interface hooks. Every finding is tagged with a MITRE ATT&CK technique ID and a severity from info to critical.

## Why This Matters

Persistence is how attackers survive reboots. After initial access, the first thing a competent adversary does is install a mechanism that brings them back. Linux has dozens of locations where code can be triggered automatically: boot services, login events, hardware changes, scheduled tasks, shell initialization, module loads, device events.

Malware picks the location by the rights it has. The Linux backdoor RotaJakiro ([ATT&CK S1078](https://attack.mitre.org/software/S1078/)) installs a systemd service when it runs as root. As an ordinary user it adds a command to `~/.bashrc` and an autostart entry for the desktop. When [Netlab described it in April 2021](https://blog.netlab.360.com/stealth_rotajakiro_backdoor_en/), it had been around for at least three years, and no scanner on VirusTotal detected any of the four known samples. The 2022 Orbit Linux malware loaded its library into every dynamically linked program, through `/etc/ld.so.preload` and a patched dynamic loader, and hooked libc functions to hide its files and connections from the tools on the system.

**Real world scenarios where this applies:**
- Incident response triage: drop the binary on a compromised host and get a full persistence inventory in seconds
- Hardening audits: baseline a clean server, then diff after deployments to catch unintended persistence
- Threat hunting: sweep a fleet for known persistence patterns like reverse shells in cron or SUID manipulation in profile scripts

## What You'll Learn

This project teaches you how Linux persistence works at every level of the boot and login sequence. By building it yourself, you'll understand:

**Security Concepts:**
- Linux persistence taxonomy: the 17 categories of locations where code runs automatically
- MITRE ATT&CK Persistence tactic (TA0003): mapping real techniques to detection logic
- Heuristic detection: pattern matching for reverse shells, download-and-execute chains, encoded payloads, alias hijacking, and privilege escalation primitives
- Baseline diffing: establishing known-good state and detecting drift

**Technical Skills:**
- Go module layout with internal packages, shared types, and a CLI layer
- Scanner registry pattern with init-time registration and parallel execution
- Concurrent scanning with errgroup and mutex-protected result collection
- Compiled regex pattern engine with severity-ranked matching
- Cobra CLI framework with subcommands, persistent flags, and structured output

**Tools and Techniques:**
- golangci-lint v2 with gci, gofumpt, golines formatters for consistent code style
- `go install` for single-command binary distribution
- just command runner for development workflows
- JSON output for SIEM ingestion and pipeline integration

## Prerequisites

**Required knowledge:**
- Go basics: structs, interfaces, goroutines, channels, error handling
- Linux filesystem layout: /etc, /home, /var/spool, /lib, /run
- Basic understanding of what services, cron, and shell profiles do

**Tools you'll need:**
- Go 1.26+ (the go.mod specifies this minimum)
- golangci-lint v2 (for linting)
- just (optional, for running development commands)
- a C compiler such as gcc (only for `just test`, because Go's race detector needs one)

**Helpful but not required:**
- Familiarity with systemd unit file syntax
- Experience with regex patterns
- Understanding of MITRE ATT&CK framework

## Quick Start

```bash
cd PROJECTS/beginner/systemd-persistence-scanner

./install.sh

sentinel scan
```

The terminal you installed from may not find `sentinel` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before `sentinel scan`.

Or without a clone, if you have Go:

```bash
CGO_ENABLED=0 go install github.com/CarterPerez-dev/sentinel/cmd/sentinel@latest
sentinel scan
```

Go puts it into `$(go env GOPATH)/bin`, usually `~/go/bin`. If your terminal does not find `sentinel` there, run `export PATH="$(go env GOPATH)/bin:$PATH"` first.

`CGO_ENABLED=0` matters for a tool you copy to other machines. Without it Go links some packages against the C library of the machine you build on, and the binary then depends on that library being present, in a recent enough version, on every machine you run it on. `./install.sh` and `just build` set it for you.

Expected output: The tool prints the SENTINEL banner in alternating cyan/red, scans all 17 persistence categories in parallel, and displays any findings grouped by severity with color-coded labels, file paths, evidence snippets, and MITRE technique IDs. A clean system is not empty. It has information entries, such as the SSH keys that may log in and the kernel modules loaded at boot, and a medium finding for every systemd generator, because those run as root before logging starts. A few stock scripts that use `wget` or `/tmp` are rated medium as well.

## Project Structure

```
systemd-persistence-scanner/
├── cmd/sentinel/          # Entry point (main.go)
├── pkg/types/             # Shared domain types (Finding, Severity, ScanResult)
├── internal/
│   ├── cli/               # Cobra commands (scan, baseline save/diff)
│   ├── scanner/           # 17 scanner modules + registry + pattern engine + file access
│   ├── baseline/          # JSON snapshot save/load/diff
│   ├── config/            # Ignore-list filtering
│   ├── report/            # Terminal and JSON output formatters
│   └── ui/                # Color, spinner, banner, symbols
├── testdata/              # Fixture files for the tests, and a small system to scan
├── Justfile               # Development command runner
└── install.sh             # Zero-friction setup script
```

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn Linux persistence techniques and MITRE ATT&CK mapping
2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see the scanner registry, parallel execution, and data flow
3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for the pattern engine, scanner modules, and baseline diffing
4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas like adding new scanners and YARA integration

## Common Issues

**"go: go.mod requires go >= 1.26.0"**
You need Go 1.26 or later. Download from https://go.dev/dl/. Since Go 1.21 the `go` command normally fetches the version a project needs. This message means that is switched off with `GOTOOLCHAIN=local`, as in the official Docker images.

**No findings on a minimal container or VM**
That's expected. Clean systems have few persistence mechanisms. Run `sentinel scan --root testdata` to scan the bundled test fixtures and see the detection engine in action. The `etc`, `home`, `root` and `var` directories in there hold links that put each fixture where it would be on a real system: root's account is backdoored in several ways, and alice's is an ordinary one.

**"[INCOMPLETE] These locations were not read in full"**
Each line below it names a location and the reason. `permission denied` means the scan needs root, because root's home, other users' homes and the crontab spool are private: run `sudo "$(command -v sentinel)" scan`. A mounted image keeps its file permissions, so `--root` needs root for them as well. `not a regular file` points at something that has no business there, such as a named pipe in place of a `.bashrc`.

## Related Projects

If you found this interesting, check out:
- [Linux CIS Hardening Auditor](../../linux-cis-hardening-auditor) - Compliance checking against CIS benchmarks
- [Simple Vulnerability Scanner](../../simple-vulnerability-scanner) - CVE-based dependency scanning
- [Linux eBPF Security Tracer](../../linux-ebpf-security-tracer) - Real-time syscall monitoring with eBPF
