```ruby
███████╗██╗███████╗███╗   ███╗
██╔════╝██║██╔════╝████╗ ████║
███████╗██║█████╗  ██╔████╔██║
╚════██║██║██╔══╝  ██║╚██╔╝██║
███████║██║███████╗██║ ╚═╝ ██║
╚══════╝╚═╝╚══════╝╚═╝     ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2314-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/siem-dashboard)
[![Python](https://img.shields.io/badge/Python-3.14+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat&logo=react&logoColor=black)](https://react.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Live Demo](https://img.shields.io/badge/Live-siem.carterperez--dev.com-green?style=flat&logo=googlechrome)](https://siem.carterperez-dev.com/)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat&logo=docker)](https://www.docker.com)

> Full-stack SIEM dashboard with real-time log correlation and MITRE ATT&CK attack scenario simulation engine.

*This is a quick overview. Security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

**[Screenshots & live demo](DEMO.md)**

## What It Does

- Takes in log events over HTTP and correlates them with three rule types: threshold, sequence, and aggregation
- Comes with six detection rules, and can run any rule against stored events to show which alerts it would raise
- Plays back four YAML attack playbooks mapped to MITRE ATT&CK (brute force, DNS tunneling, phishing, privilege escalation) through the same pipeline as real logs
- Updates the browser live over Server-Sent Events: a new alert shows a toast on every page, and the log viewer refreshes as events arrive
- Tracks each alert through its lifecycle (acknowledge, investigate, resolve, false positive)
- Runs in Docker Compose for development and production, with `just` recipes for both

## Quick Start

```bash
docker compose -f dev.compose.yml up --build
```

Open `http://localhost:8431`, create an account, and start the "Brute Force with Lateral Movement" scenario. Two alerts show up within a few seconds. The development stack needs no configuration.

For production, create `.env` with random secrets once, then build and start:

```bash
just env
just prod-build
```

It is served at the same address, so stop one stack before you start the other. There is also a live demo at [siem.carterperez-dev.com](https://siem.carterperez-dev.com/).

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Stack

**Backend:** Flask, MongoEngine, Redis Streams, Pydantic, Argon2, JWT, Gunicorn

**Frontend:** React 19, TypeScript, Vite, TanStack Query, Zustand, visx, SCSS Modules

**Data:** MongoDB 9, Redis 7

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites and quick start |
| [01 - Concepts](learn/01-CONCEPTS.md) | Security theory and real-world breaches |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | System design and data flow |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code walkthrough |
| [04 - Challenges](learn/04-CHALLENGES.md) | Extension ideas and exercises |

## License

AGPL 3.0
