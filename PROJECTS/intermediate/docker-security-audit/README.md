```regex
██████╗  ██████╗  ██████╗██╗  ██╗███████╗███████╗ ██████╗
██╔══██╗██╔═══██╗██╔════╝██║ ██╔╝██╔════╝██╔════╝██╔════╝
██║  ██║██║   ██║██║     █████╔╝ ███████╗█████╗  ██║
██║  ██║██║   ██║██║     ██╔═██╗ ╚════██║██╔══╝  ██║
██████╔╝╚██████╔╝╚██████╗██║  ██╗███████║███████╗╚██████╗
╚═════╝  ╚═════╝  ╚═════╝╚═╝  ╚═╝╚══════╝╚══════╝ ╚═════╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%238-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/docker-security-audit)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Go Report Card](https://goreportcard.com/badge/github.com/CarterPerez-dev/docksec)](https://goreportcard.com/report/github.com/CarterPerez-dev/docksec)
[![Docker](https://img.shields.io/badge/Docker-required-2496ED?style=flat&logo=docker)](https://www.docker.com)

> Docker security audit CLI that checks containers, images, and Dockerfiles against CIS Docker Benchmark v1.6.0.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Scans containers, images, the Docker daemon, Dockerfiles, and compose files for misconfigurations
- Checks against CIS Docker Benchmark v1.6.0 with severity scoring
- Detects privileged containers, dangerous capabilities, socket mounts, and namespace sharing
- Finds hardcoded secrets in Dockerfiles, compose files, and the variables and build history of images
- Outputs terminal (colored), JSON, SARIF (GitHub Security tab), and JUnit formats
- Supports severity filtering, and fails CI/CD pipelines from a severity you choose
- Validates AppArmor/seccomp profiles, resource limits, and user namespace remapping

## Quick Start

```bash
go install github.com/CarterPerez-dev/docksec/cmd/docksec@latest
docksec scan
```

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Commands

```bash
docksec scan                                             # scan all targets with colored output
docksec scan --file Dockerfile --file compose.yml        # scan only these files, Docker not needed
docksec scan --target all --file compose.yml             # scan all targets and a file
docksec scan --output sarif --output-file results.sarif  # export SARIF for GitHub Security tab
docksec scan --severity critical,high                    # show only these severities
docksec scan --cis 5.5,5.32                              # scan only for these CIS controls
docksec scan --exclude-container 'test-*'                # skip containers by name
docksec scan --quiet                                     # print only the totals
docksec scan --fail-on high                              # exit non-zero for CI pipelines
docksec benchmark show 5.5                               # explain one CIS control
```

| Exit code | Meaning |
|-----------|---------|
| 0 | The scan finished and no finding reached `--fail-on` |
| 1 | A finding reached `--fail-on` |
| 2 | The scan did not run or could not read every target |

The report lists every target that could not be read, in all four formats. That includes the files a compose file brings in with `include` or `extends`, because docksec does not follow either. Scan the merged file that `docker compose config --no-interpolate` prints instead.

`--severity` only changes what the report shows. `--fail-on` still sees every finding. `--cis` changes what the scan is about, so it narrows both. A control that nothing in the scan checks is an error, because it would otherwise look like a pass. So is an `--include-container` pattern that no container matches, and an empty value, which `--file "$COMPOSE_FILE"` passes when the variable is not set.

Hardcoded secrets are rated HIGH, so `--fail-on critical` lets them pass. `docksec benchmark show 4.10` prints the highest severity a finding of that control can have.

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | Security theory and real-world breaches |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |
| [Package Guide](learn/PACKAGES.md) | What each package does and how to extend it |


## License

AGPL 3.0
