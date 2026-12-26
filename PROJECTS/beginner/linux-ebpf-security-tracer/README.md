```ruby
███████╗██████╗ ██████╗ ███████╗    ████████╗██████╗  █████╗  ██████╗███████╗██████╗
██╔════╝██╔══██╗██╔══██╗██╔════╝    ╚══██╔══╝██╔══██╗██╔══██╗██╔════╝██╔════╝██╔══██╗
█████╗  ██████╔╝██████╔╝█████╗         ██║   ██████╔╝███████║██║     █████╗  ██████╔╝
██╔══╝  ██╔══██╗██╔═══╝ ██╔══╝         ██║   ██╔══██╗██╔══██║██║     ██╔══╝  ██╔══██╗
███████╗██████╔╝██║     ██║            ██║   ██║  ██║██║  ██║╚██████╗███████╗██║  ██║
╚══════╝╚═════╝ ╚═╝     ╚═╝            ╚═╝   ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚══════╝╚═╝  ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2322-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/beginner/linux-ebpf-security-tracer)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat&logo=python&logoColor=white)](https://python.org)
[![C](https://img.shields.io/badge/C-eBPF-A8B9CC?style=flat&logo=c&logoColor=black)](https://ebpf.io)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)

> Real-time syscall tracing tool using eBPF for security observability — monitors process execution, file access, network connections, privilege changes, and system operations to detect suspicious behavior.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Real-time syscall monitoring via eBPF tracepoints (process, file, network, privilege, system)
- 10 built-in detection rules mapped to MITRE ATT&CK techniques
- Correlated event analysis for reverse shell detection
- Multiple output formats: live color-coded stream, JSON, table summary
- Configurable severity filtering (LOW, MEDIUM, HIGH, CRITICAL)
- Event enrichment from /proc filesystem (parent process, username)
- Clean signal handling and eBPF program cleanup

## Quick Start

```bash
./install.sh
sudo .venv/bin/ebpf-tracer
```

The installer gets BCC and the kernel headers from your distribution, creates `.venv` with uv, and links the BCC Python package into it. It knows the packages of Debian, Ubuntu, Fedora, RHEL, Arch, openSUSE, Alpine, and the distributions based on them. Anywhere else, install BCC and its Python bindings first. It exits with an error if the environment cannot import `bcc` at the end.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Usage

```bash
sudo .venv/bin/ebpf-tracer                     # every traced syscall (live mode)
sudo .venv/bin/ebpf-tracer -f json -s MEDIUM   # JSON output, MEDIUM+ severity
sudo .venv/bin/ebpf-tracer -f json | jq .      # stdout is only events, one per line
sudo .venv/bin/ebpf-tracer -t network          # only network events
sudo .venv/bin/ebpf-tracer --detections        # only show detection alerts
sudo .venv/bin/ebpf-tracer -c nginx            # filter by process name
sudo .venv/bin/ebpf-tracer -o events.jsonl     # write events to file while streaming
```

Start the script by its path as shown. sudo resets `PATH`, so it does not find uv in `~/.local/bin`. Status messages go to stderr. The kernel keeps only the first 15 bytes of a process name, so `-c` compares no more than that.

## Detection Rules

| ID | Name | Severity | MITRE ATT&CK | Trigger |
|----|------|----------|--------------|---------|
| D001 | Privilege Escalation | CRITICAL | T1548 | Non-root process sets its real user ID to 0 (setuid, setreuid, setresuid) |
| D002 | Sensitive File Read | MEDIUM | T1003.008 | /etc/shadow access by non-root |
| D003 | SSH Key Access | MEDIUM | T1552.004 | SSH key file access |
| D004 | Process Injection | MEDIUM | T1055.008 | ptrace ATTACH/SEIZE |
| D005 | Kernel Module Load | HIGH | T1547.006 | init_module or finit_module syscall |
| D006 | Reverse Shell | CRITICAL | T1059.004 | A shell opens a TCP connection, or a process opens one and starts a shell within 10 seconds, in either order |
| D007 | Persistence via Cron | MEDIUM | T1053.003 | Write to, or rename into, cron directories |
| D008 | Persistence via Systemd | MEDIUM | T1543.002 | Write to, or rename into, systemd unit dirs |
| D009 | Log Tampering | MEDIUM | T1070.002 | Log file deleted or emptied |
| D010 | Suspicious Mount | HIGH | T1611 | mount, fsopen or move_mount syscall |

Some of these are also part of normal administration: `sudo` and `su` raise D001, a new SSH session that uses a forwarded port raises D006, log rotation raises D009, and every mount raises D010. [Limitations](learn/02-ARCHITECTURE.md#limitations) lists what the rules do not see.

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | eBPF theory and security observability |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |

## License

AGPL 3.0
