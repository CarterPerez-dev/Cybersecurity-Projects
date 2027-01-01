# 00-OVERVIEW.md

# Credential Enumeration

## What This Is

A command-line tool that scans Linux home directories for exposed credentials after gaining access to a system. It checks 7 categories of credential storage: SSH keys, browser data, cloud provider configs (AWS/GCP/Azure/Kubernetes), shell history, keyrings, Git credential stores, and application tokens. Each finding is classified by severity based on file permissions and exposure risk. Written in Nim and compiled to a single file, which can be linked statically to run on any Linux.

## Why This Matters

Credentials left in home directories are one of the most reliable footholds attackers find after initial access. [SSH-Snake](https://sysdig.com/blog/ssh-snake/), a worm released in January 2024, needs nothing else: it collects the SSH keys and the shell history on a host and uses them to log in to the next one. In the [CircleCI incident](https://circleci.com/blog/jan-4-2023-incident-report/) (January 2023), malware on an engineer's laptop stole a session cookie, which gave the attacker access to customer secrets. In the [Uber breach](https://blog.gitguardian.com/uber-breach-2022/) of September 2022, an attacker logged in as a contractor and reportedly found hardcoded admin credentials in a PowerShell script on the internal network.

These aren't exotic attack techniques. MITRE ATT&CK catalogs them as T1552 (Unsecured Credentials) with sub-techniques for credentials in files (T1552.001), shell history (T1552.003), and private keys (T1552.004). Separately, T1555 covers credentials from password stores (T1555.003 for web browsers, T1555.005 for password managers). These techniques appear in nearly every post-access kill chain because they work so often and so reliably.

This project teaches you what attackers look for, where they look, and how to detect that exposure before it gets exploited.

**Real world scenarios where this applies:**
- Red team operators mapping available credentials after landing on a Linux workstation
- Blue team defenders auditing developer machines for credential hygiene
- Security engineers building credential exposure into CI/CD compliance checks
- System administrators verifying SSH key permissions across fleet machines
- Incident responders determining what credentials an attacker could have accessed

## What You'll Learn

**Security Concepts:**
- MITRE ATT&CK credential access techniques (T1552, T1555) and how they map to real file system locations
- Linux file permission model and why an SSH private key is worse off at 0644 than at 0600
- How browsers store credentials (Firefox's logins.json + key4.db, Chromium's Login Data SQLite database)
- Cloud credential storage patterns across AWS, GCP, Azure, and Kubernetes
- Shell history as an intelligence source: leaked secrets in exports, credential-bearing commands, .env files

**Technical Skills:**
- Building a modular scanner architecture with pluggable collectors in Nim
- Unix file permission inspection using POSIX stat syscalls
- Pattern matching for secret detection across shell history and config files
- Structured severity classification based on permission analysis
- Dual output rendering: colored terminal with box drawing and structured JSON

**Tools and Techniques:**
- Nim systems programming with ORC memory management and zero-exception guarantees (`{.push raises: [].}`)
- Static binary compilation with musl for deployment without runtime dependencies
- Cross-compilation targeting x86_64 and aarch64 with the C compiler of Zig
- Docker-based integration testing with planted credential fixtures
- Just as a task runner for build, test, and release workflows

## Prerequisites

**Required knowledge:**
- Linux fundamentals: navigating the file system, understanding home directory layout, reading file permissions with `ls -la`
- Basic programming concepts: functions, loops, conditionals, data structures. Nim reads like Python with type annotations, so Python experience transfers well
- Security basics: what credentials are, why unprotected credentials are dangerous, what SSH keys do

**Tools you'll need:**
- Nim 2.2.0+ and gcc for the `just` recipes. `install.sh` manages without both
- Docker (for integration tests)
- Just task runner (optional but recommended)
- A Linux system (the tool targets Linux credential stores specifically)

**Only for some builds:**
- `musl-gcc` for a small static binary (Debian and Ubuntu: `apt install musl-tools`)
- UPX for `just release-small`
- [Zig](https://ziglang.org/download/) for `just build-x86` and `just build-arm64`

**Helpful but not required:**
- Familiarity with Nim syntax. If you know Python, you can read Nim. The significant differences are compile-time types and manual memory layout
- Experience with penetration testing or red team operations provides context for why these credential locations matter
- Understanding of cloud provider authentication (AWS IAM, GCP service accounts, Kubernetes RBAC)

## Quick Start

```bash
cd PROJECTS/intermediate/credential-enumeration

bash install.sh

credenum
```

The terminal you installed from may not find `credenum` yet. Open a new one, or run the `export PATH=...` line that the installer prints, before the second command.

Expected output: A colored terminal report showing findings grouped by module (SSH, browser, cloud, history, keyring, git, apptoken). Each finding shows a severity badge, file path, permissions, and modification timestamp. The summary at the bottom shows total findings by severity.

To see every path a scan looks at, without reading any of them:

```bash
credenum --dry-run
```

To run with JSON output:

```bash
credenum --format json
```

To scan specific modules only:

```bash
credenum --modules ssh,git,cloud
```

To save the report to a file that only you can read:

```bash
credenum --format json --output report.json
```

To run the unit and scan tests:

```bash
just test
```

To run the integration test suite:

```bash
just docker-test
```

This builds a Docker image, for which it needs a network connection. The image has a home with planted credentials of all 7 categories. The test checks the path, severity and description of every finding in it, and that a second home, with the same tools but no credentials, scans clean.

## Project Structure

```
credential-enumeration/
├── src/
│   ├── harvester.nim              # Entry point, CLI parser, main orchestration
│   ├── runner.nim                 # Routes categories to collectors, aggregates results
│   ├── types.nim                  # Core data structures (Finding, Report, Severity, etc)
│   ├── config.nim                 # All constants: paths, patterns, thresholds, colors
│   ├── collectors/
│   │   ├── base.nim               # Shared utilities: file ops, permissions, finding factories
│   │   ├── browser.nim            # Firefox profiles + Chromium variants
│   │   ├── ssh.nim                # Private keys, config, authorized_keys, known_hosts
│   │   ├── git.nim                # .git-credentials, config helpers, GitHub/GitLab tokens
│   │   ├── cloud.nim              # AWS, GCP, Azure, Kubernetes credential files
│   │   ├── history.nim            # Shell history files and .env files
│   │   ├── commands.nim           # Finds credentials in one recorded command line
│   │   ├── keyring.nim            # GNOME Keyring, KDE Wallet, KeePass, pass, Bitwarden
│   │   └── apptoken.nim           # Database creds, dev tokens, infra tokens, Docker auth
│   └── output/
│       ├── terminal.nim           # Box-drawn colored terminal renderer
│       ├── json.nim               # Structured JSON output with metadata
│       └── text.nim               # Makes scanned text safe to print, writes it completely
├── tests/
│   ├── test_all.nim               # Unit tests, imports all suites below
│   ├── homes.nim                  # Builds throwaway homes for the suites
│   ├── test_*.nim                 # Collectors, command line, install.sh, integration scripts
│   └── docker/
│       ├── Dockerfile             # Multi-stage: nim builder + ubuntu test runtime
│       ├── plant.sh               # Creates a home full of credentials and one without
│       └── validate.sh            # Integration test: scans both, checks every finding
├── scripts/
│   └── zigcc                      # Zig's C compiler as one command, for cross-compiling
├── config.nims                    # Nim compiler switches (ORC, musl, zigcc, cross-compile)
├── credenum.nimble                # Package manifest
├── Justfile                       # Build, test, release, format commands
└── install.sh                     # One-step install: toolchain, compile, PATH setup
```

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn about credential exposure vectors, Linux file permissions, how browsers and cloud providers store secrets, and real breaches driven by unsecured credentials
2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see the collector-based design, how severity classification works, and why the type system is structured the way it is
3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for detailed breakdowns of the CLI parser, each collector module, the permission analysis logic, and the output renderers
4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas ranging from adding new collectors to building a remediation engine

## Common Issues

**Nim version too old**
```
  ! nim 1.6.14 is older than 2.2 and cannot build this
  + downloading Nim 2.4.4 for this build only
```
Solution: Nothing to do for the installation, `install.sh` continues with a temporary compiler. The `just` recipes use your own Nim, so update it with `choosenim stable` or install it from https://nim-lang.org/install.html. If `install.sh` says that `nim` does not work because no installation has been chosen, `nim` is only the launcher of choosenim without a compiler behind it. The same command fixes that.

**The binary does not start on another machine**
```
./credenum: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.34' not found (required by ./credenum)
```
Solution: The binary is linked dynamically and needs a C library at least as new as the one it was built with. On Alpine, which has no glibc, the same binary fails with `not found`. `just build` and `just release` always link dynamically, and `install.sh` does so when it finds no `musl-gcc`. Use `just release-static` for a binary that you want to copy. It works without `musl-gcc` too, but then it contains glibc and is about three times as large.

**The scan exits with code 2**
```
Cannot list /home/bob/app/pgdata: Permission denied
```
Solution: The scan could not check everything, so it does not claim that the home is clean. The lines with a cross in each module say what is missing. Run the scan as the owner of the files or as root, or exclude the path if you accept that it is not checked: `credenum --exclude app/pgdata`.

**The integration test fails after a change to a collector**
```
  x critical .aws/credentials: AWS credentials file: 2 profiles, 1 static keys, 1 session keys
```
Solution: Each line names the severity, path and description that a finding must have. If you changed one of them on purpose, update the check in `tests/docker/validate.sh`. When only `no other findings` fails, the scan reports something that no check expects.

**Binary too large**
The debug build is about 1.1MB. `just release` optimizes it and strips the symbols, which leaves about 300KB. `just release-small` links it statically and compresses it with UPX. With `musl-gcc` installed the result is under 200KB.

## Related Projects

If you found this interesting, check out:
- **[secrets-scanner](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/secrets-scanner)** - Scans codebases and git history for leaked secrets using entropy analysis and pattern matching. Complements this project by covering the repository side rather than the file system side
- **[docker-security-audit](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/docker-security-audit)** - CIS Docker Benchmark scanner. Focuses on container security, where misconfigured containers can expose the same credential files this tool detects
- **[api-rate-limiter](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/api-rate-limiter)** - Enterprise rate limiting for FastAPI. Shows how stolen API credentials (the kind this tool finds) get used to abuse API endpoints
