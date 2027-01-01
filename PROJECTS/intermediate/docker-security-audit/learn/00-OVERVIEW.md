# Docker Security Audit Tool (docksec)

## What This Is

A Go-based CLI tool that scans Docker environments for security misconfigurations and validates them against the CIS Docker Benchmark. It analyzes containers, running or stopped, daemon settings, images, Dockerfiles, and docker-compose files to identify vulnerabilities like privileged containers, dangerous capabilities, Docker socket mounts, and hardcoded secrets.

## Why This Matters

Docker containers don't provide security by default. A single misconfiguration can give an attacker complete control over your host system. This tool catches those mistakes before they become breaches.

**Real world scenarios where this applies:**

- **Docker socket mounts**: The install instructions of Portainer and Traefik mount `/var/run/docker.sock`, because both tools have to see or manage other containers. Whoever takes over a container with that mount can start a second one with the host's disk in it. After that, no exploit is needed.

- **Privilege escalation through capabilities**: In 2014 the "Shocker" proof of concept read the host's `/etc/shadow` from inside a container. It used `CAP_DAC_READ_SEARCH`, which Docker 0.11 left to every container, to open files by inode number instead of by path. Docker's default set no longer has that capability, but `--cap-add` brings it back.

- **Secret exposure in images**: A 2023 study looked at 337,171 images from Docker Hub and private registries. 8.5% of them contained secrets, among them 52,107 private keys and 3,158 API secrets. ([Dahlmanns et al., ASIA CCS 2023](https://arxiv.org/abs/2307.03958))

## What You'll Learn

This project teaches you how container security actually works under the hood. By building and extending it, you'll understand:

**Security Concepts:**
- **CIS Docker Benchmark compliance** - industry standard security controls covering host config, daemon settings, images, and runtime. You'll learn which of the 117 controls a tool can check from the outside, and why the others need a person.
- **Linux capabilities model** - how the 41 discrete privileges work, which ones enable container escape (like `CAP_SYS_ADMIN` and `CAP_SYS_PTRACE`), and how to audit them programmatically.
- **Namespace isolation boundaries** - what PID, network, IPC, and mount namespaces protect against, and how sharing host namespaces breaks that protection.
- **Security profiles (seccomp, AppArmor, SELinux)** - how syscall filtering and mandatory access control actually prevent attacks, not just theoretical defense-in-depth concepts.
- **Secret detection techniques** - pattern matching with regex, entropy analysis using Shannon entropy, and why both are needed to catch different types of leaked credentials.

**Technical Skills:**
- **Docker API interaction** - using the official Docker client library to introspect containers, images, and daemon configuration without shell commands.
- **Static analysis of build files** - parsing Dockerfiles with AST (abstract syntax tree) to detect security issues at build time, before images ever run.
- **Concurrency without locks** - running independent checks side by side with Go's errgroup, and keeping their results and errors in order.
- **Security reporting formats** - generating SARIF (Static Analysis Results Interchange Format) for GitHub Security, JUnit for CI/CD, and structured JSON for automation.

**Tools and Techniques:**
- **moby/buildkit parser** - the same parser Docker uses to understand Dockerfile syntax, giving you access to instruction metadata and line numbers for precise findings.
- **mvdan.cc/sh parser** - a parser for shell scripts, which tells a command that runs `sudo` from one that only installs it, and a download that goes into a shell from one that goes into a file.
- **CIS Benchmark mapping** - translating security controls into automated checks, including which controls the benchmark marks as Automated and which need a person to judge them.
- **YAML node traversal** - navigating docker-compose files as structured data rather than text, handling both mapping and sequence formats for the same logical configuration.

## Prerequisites

Before starting, you should understand:

**Required knowledge:**
- **Go basics** - structs, interfaces, goroutines, channels. You'll be reading and modifying Go code that runs several analyzers at once with an errgroup.
- **Docker fundamentals** - images vs containers, how volumes work, what ports do. You need to know the difference between `docker run --privileged` and `--cap-add=NET_ADMIN`.
- **Linux security model** - what root can do, basic permission concepts, why running as UID 0 is dangerous. Understanding `/proc` and `/sys` helps but isn't required.
- **Command line proficiency** - comfortable with `docker inspect`, reading JSON output, understanding exit codes and stderr vs stdout.

**Tools you'll need:**
- **Go** - `go.mod` asks for version 1.26.8. An older Go, from 1.21 on, downloads that version by itself.
- **Docker Engine 19.03 or newer** - running locally or accessible via `DOCKER_HOST`. Docker Desktop on Mac/Windows works fine. You don't need it to scan files or to run the tests.
- **just** (optional) - runs the recipes in the `justfile`, such as `just build` and `just test`. Type `just` to list them.
- **Git** - to clone the repository and track your changes

**Helpful but not required:**
- Experience with security scanning tools like Trivy, Snyk, or Anchore
- Familiarity with the CIS Benchmark PDFs (the tool teaches you the controls)
- Knowledge of Go testing and benchmarking

## Quick Start

Get the project running locally:

```bash
# Clone and navigate
cd PROJECTS/intermediate/docker-security-audit

# Build the binary
go build -o docksec ./cmd/docksec

# Scan containers, images, and the daemon
./docksec scan

# Scan specific targets
./docksec scan --target containers
./docksec scan --target daemon
./docksec scan --target images

# Scan a Dockerfile or a compose file, which works without Docker
./docksec scan --file Dockerfile
./docksec scan --file docker-compose.yml

# Scan a file and everything on the host
./docksec scan --target all --file docker-compose.yml

# Generate JSON output for automation
./docksec scan --output json --output-file results.json

# Generate SARIF for GitHub Security
./docksec scan --output sarif --output-file results.sarif

# Show only some severities
./docksec scan --severity high,critical

# Scan only for some CIS controls
./docksec scan --cis 5.5,5.32

# Scan only some containers, or all but some
./docksec scan --include-container 'web-*'
./docksec scan --exclude-container 'test-*'

# Print only the totals
./docksec scan --quiet

# Fail CI builds on findings
./docksec scan --fail-on high
```

Expected output: Terminal report grouped by category (Container Runtime, Docker Daemon, etc.) showing findings with severity levels, CIS control IDs, descriptions, and remediation steps. Zero findings if your Docker environment is properly secured.

The exit code is 1 when a finding reaches `--fail-on`, even if `--severity` hides it. It is 2 when the scan could not read every target, and the report then lists what was not scanned. It is also 2 when the scan did not run at all, for example because of a typo like `--fail-on critcal`.

Hardcoded secrets are rated HIGH, so a pipeline that only fails on CRITICAL lets them through. `./docksec benchmark show 4.10` prints the highest severity a finding of a control can have.

## Project Structure

```
docker-security-audit/
├── cmd/
│   └── docksec/
│       └── main.go              # CLI entry point, Cobra commands
├── internal/
│   ├── analyzer/
│   │   ├── analyzer.go          # Analyzer interface
│   │   ├── container.go         # Checks of running and stopped containers
│   │   ├── daemon.go            # Docker daemon config checks
│   │   ├── image.go             # Image metadata and history checks
│   │   ├── dockerfile.go        # Dockerfile static analysis
│   │   └── compose.go           # docker-compose.yml checks
│   ├── benchmark/
│   │   └── controls.go          # CIS Docker Benchmark control registry
│   ├── config/
│   │   ├── config.go            # Configuration struct and filters
│   │   └── constants.go         # Worker counts, timeouts, thresholds
│   ├── docker/
│   │   ├── client.go            # Docker API client wrapper
│   │   └── dockertest/          # Fake Docker daemon for tests
│   ├── finding/
│   │   └── finding.go           # Finding data model and collection
│   ├── parser/
│   │   ├── dockerfile.go        # Build stages, instructions, variables
│   │   ├── buildargs.go         # ARG and ENV values at every line
│   │   ├── composetree.go       # Compose anchors, merge keys, booleans
│   │   ├── interpolate.go       # Compose ${VARIABLE:-default} values
│   │   └── compose.go           # Compose port syntax
│   ├── report/
│   │   ├── reporter.go          # Reporter interface and factory
│   │   ├── content.go           # What a report shows and leaves out
│   │   ├── terminal.go          # Human-readable output
│   │   ├── json.go              # Structured JSON output
│   │   ├── sarif.go             # SARIF 2.1.0 format
│   │   └── junit.go             # JUnit XML for CI/CD
│   ├── rules/
│   │   ├── capabilities.go      # 41 Linux capabilities with risk levels
│   │   ├── downloads.go         # Shell commands that run what they download
│   │   ├── paths.go             # 200+ sensitive host paths
│   │   ├── programs.go          # Programs that run or print their arguments
│   │   ├── secrets.go           # 100+ secret patterns and entropy
│   │   ├── shell.go             # Every command of a shell script
│   │   └── sudo.go              # Shell commands that run sudo
│   └── scanner/
│       └── scanner.go           # Main scan orchestration
├── tests/                       # Fixture tests and the files they scan
├── Dockerfile                   # Multi-stage build for container deployment
├── go.mod                       # Dependencies
└── go.sum
```

[PACKAGES.md](./PACKAGES.md) explains what each package does and how to extend it.

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn how Linux capabilities, namespaces, and security profiles actually work at the kernel level.

2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see how the scanner orchestrates concurrent analyzers, applies rules, and generates findings.

3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for detailed implementation walkthroughs with actual code from the project, and keep [PACKAGES.md](./PACKAGES.md) open to look up a package.

4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for specific ideas to add features like runtime monitoring, Kubernetes integration, and custom policies.

## Common Issues

**Docker daemon not accessible**
```
Error: docker daemon not accessible: pinging docker daemon: failed to connect to the docker API at unix:///var/run/docker.sock; check if the path is correct and if the daemon is running: dial unix /var/run/docker.sock: connect: no such file or directory
```
Solution: Check that Docker is running (`docker ps` works), your user is in the `docker` group, or set `DOCKER_HOST` if using remote Docker. If `docker ps` works and docksec still fails, the `docker` command uses a context that docksec does not read. `docker context inspect --format '{{.Endpoints.docker.Host}}'` prints the address for `DOCKER_HOST`.

**No findings on known vulnerable containers**
Solution: Check your flags. `--severity high` shows only HIGH findings, not CRITICAL ones. The report then ends with a line like `Left out by --severity high: 3 findings (1 CRITICAL, 2 MEDIUM)`. There is one for `--include-container` and `--exclude-container` as well, with the number of containers. `--file` without `--target` scans only the files. Use `--verbose` to see which analyzers run.

**Build fails with "module not found"**
Solution: Run `go mod download` to fetch dependencies.

**SARIF file not showing in GitHub Security**
Solution: Upload it in a GitHub Actions workflow using `github/codeql-action/upload-sarif@v4`. The job needs the `security-events: write` permission. SARIF files don't auto-upload, they need explicit CI integration.

## Related Projects

If you found this interesting, check out:

- **Trivy** - comprehensive vulnerability scanner that includes configuration scanning. This project focuses specifically on runtime and build-time Docker security.
- **Falco** - runtime security monitoring using eBPF. Complements this tool by detecting threats during execution.
- **Docker Bench Security** - Docker's own script for the same benchmark, which writes a text log and a JSON log. This project adds SARIF and JUnit output, exit codes for CI/CD, and scans of Dockerfiles and compose files.
