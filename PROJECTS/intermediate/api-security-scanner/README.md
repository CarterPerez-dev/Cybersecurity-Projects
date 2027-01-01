```ruby
███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%231-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/api-security-scanner)
[![Python](https://img.shields.io/badge/Python-3.13+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat&logo=react&logoColor=black)](https://react.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat&logo=docker)](https://www.docker.com)
[![OWASP](https://img.shields.io/badge/OWASP-API_Top_10-orange?style=flat)](https://owasp.org/API-Security/)

> Full-stack API vulnerability scanner with a React dashboard. It looks for three of the OWASP API Security Top 10 and for SQL injection.

*Learn docs here: [learn modules](#learn).*

## What It Does

- Tests an endpoint for broken object level authorization (IDOR), broken authentication, and missing rate limits
- Looks for SQL injection in a query parameter: by error messages, by different answers, and by delays
- Runs the tests you choose, with a limit on the time and the number of requests of each one
- JWT auth with bcrypt password hashing, and users only see their own scans
- Keeps every scan with the evidence behind its findings until you delete it
- Full React dashboard for starting scans and reviewing results

## Quick Start

```bash
echo "SECRET_KEY=$(openssl rand -hex 32)" >> .env
docker compose up -d
```

Visit `http://localhost:44380` to open the dashboard.

The first command creates the key that signs login tokens. Anyone who knows it can log in as any user, so the stack does not start without one. Run it once: a new key logs everybody out. [`.env.example`](.env.example) lists the other settings. The stack needs Docker Compose 2.24 or newer.

Scans only reach public addresses, so nobody who registers can use the scanner to look around in your network. To scan an API in that network, add `SCANNER_ALLOW_PRIVATE_TARGETS=true` to `.env` and run `docker compose up -d` again, but only where you trust everybody who can open the dashboard. If the API runs on this machine, use its address in the network. For the scanner, `localhost` is its own container.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Tests

```bash
(cd backend && uv run --all-extras pytest)
(cd frontend && pnpm install && pnpm test)
```

The backend tests need neither Docker nor the network. They use SQLite instead of PostgreSQL and a fake target that answers the scanners. The frontend tests run the whole app in jsdom and answer its API requests themselves.

## Stack

**Backend:** FastAPI, SQLAlchemy, PostgreSQL, requests

**Frontend:** React, TypeScript, Vite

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
