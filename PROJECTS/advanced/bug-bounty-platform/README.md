```ruby
██████╗ ██╗   ██╗ ██████╗     ██████╗  ██████╗ ██╗   ██╗███╗   ██╗████████╗██╗   ██╗
██╔══██╗██║   ██║██╔════╝     ██╔══██╗██╔═══██╗██║   ██║████╗  ██║╚══██╔══╝╚██╗ ██╔╝
██████╔╝██║   ██║██║  ███╗    ██████╔╝██║   ██║██║   ██║██╔██╗ ██║   ██║    ╚████╔╝
██╔══██╗██║   ██║██║   ██║    ██╔══██╗██║   ██║██║   ██║██║╚██╗██║   ██║     ╚██╔╝
██████╔╝╚██████╔╝╚██████╔╝    ██████╔╝╚██████╔╝╚██████╔╝██║ ╚████║   ██║      ██║
╚═════╝  ╚═════╝  ╚═════╝     ╚═════╝  ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝   ╚═╝      ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%236-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/bug-bounty-platform)
[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat&logo=react&logoColor=black)](https://react.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Live Demo](https://img.shields.io/badge/Live-bugbounty.carterperez--dev.com-green?style=flat&logo=googlechrome)](https://bugbounty.carterperez-dev.com/)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat&logo=docker)](https://www.docker.com)

> Bug bounty platform where companies publish programs, researchers report vulnerabilities, and both follow each report from triage to bounty.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Programs with a scope, reward tiers per severity, and a stated response time
- Reports that move through a fixed triage workflow, with a final severity, CVSS score, CWE ID, and bounty set by the company
- Comments between researcher and company, and internal notes that only the company sees
- Earnings and a reputation score for researchers, calculated from their accepted reports
- Short-lived JWT access tokens and rotating refresh tokens, with one session per login and a way to end all of them at once
- Admin panel for users, programs, and reports, and ownership checks everywhere else
- Drafts for the texts of programs, assets, reports, and comments, which survive a reload and a session that ends
- Input validation and rate limits on every route except the API documentation, with stricter limits for login, sign-up, and password changes
- Layered backend (routes, services, repositories) with strict type checks across ~7,000 lines of code

## Quick Start

```bash
just setup
docker compose up -d
```

`just setup` writes `.env` with random secrets for this installation. Without `just`, run `bash setup.sh`. To get an admin account, set `ADMIN_EMAIL` in `.env` before you start the containers and sign up with that address.

Visit `http://localhost:8420` or the live demo at [bugbounty.carterperez-dev.com](https://bugbounty.carterperez-dev.com/)

To publish the site through a Cloudflare Tunnel, set `CLOUDFLARE_TUNNEL_TOKEN` in `.env` and run `just tunnel-start` instead of `docker compose up -d`.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Stack

**Backend:** FastAPI, SQLAlchemy 2.0+, PostgreSQL 18, Redis 7, Alembic, Argon2id, JWT

**Frontend:** React 19, TypeScript 5.9, Vite 8, React Router 7, TanStack Query v5, Zustand

## Learn

This project includes learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [Architecture](learn/ARCHITECTURE.md) | System design, layers, and infrastructure |
| [Design Patterns](learn/PATTERNS.md) | Dependency injection, repositories, and other patterns |
| [Database Design](learn/DATABASE.md) | Schema, report workflow, indexes, and migrations |
| [Security](learn/SECURITY.md) | Authentication, authorization, passwords, and rate limiting |
| [Getting Started](learn/GETTING-STARTED.md) | Building the first slice of a similar platform from scratch |

## License

AGPL 3.0
