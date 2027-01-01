# Hive Honeypot Network

## What This Is

A multi-protocol honeypot network that simulates six real services (SSH, HTTP, FTP, SMB, MySQL, Redis), captures every attacker interaction, maps behavior to MITRE ATT&CK techniques, extracts threat intelligence (IOCs), and visualizes it all through a real-time web dashboard. Built entirely in Go with a React frontend.

## Why This Matters

Honeypots are one of the most effective ways to study real attacker behavior. Every connection to a honeypot is suspicious by definition since legitimate users have no reason to interact with fake services. Security teams at companies like Deutsche Telekom, Rapid7, and SANS use honeypot networks to detect compromised hosts, collect malware samples, and track attack campaigns.

In 2019, Sophos put ten SSH honeypots online in ten AWS data centers. The first login attempt came after 52 seconds, and the busiest honeypot counted more than 950,000 in 30 days. Organizations running honeypots routinely discover compromised internal hosts attempting lateral movement, catching what firewall logs miss.

**Real world scenarios where this applies:**
- A SOC team deploys internal honeypots alongside production servers. When an attacker moves laterally after initial compromise, they hit the honeypot and trigger immediate alerting, catching what EDR missed
- A threat intelligence team runs public-facing honeypots to track botnet campaigns, collecting IoCs (IP addresses, malware hashes, credential lists) that feed into their SIEM and blocklists
- An incident responder uses honeypot session replays to understand exactly what commands an attacker ran, what tools they downloaded, and what persistence mechanisms they installed

## What You'll Learn

This project teaches you how honeypots work at the protocol level. By implementing each service from scratch, you understand both the attacker's perspective and the defender's tooling.

**Security Concepts:**
- Protocol emulation at depth levels: how much of SSH, HTTP, FTP, SMB, MySQL, and Redis you need to implement to fool automated tools vs. human attackers
- MITRE ATT&CK technique detection: mapping raw events (brute force attempts, discovery commands, tool transfers) to framework technique IDs
- Indicator of Compromise extraction: pulling IP addresses, URLs, domains, and the user agents of attack tools from protocol-level event data

**Technical Skills:**
- Building TCP servers that speak real wire protocols (SSH handshake, MySQL greeting packets, RESP commands, SMB negotiate)
- Event-driven architecture with fan-out pub/sub, worker pools, and non-blocking channels in Go
- Full-stack application development with Go backend, PostgreSQL persistence, Redis streaming, and React dashboard

**Tools and Techniques:**
- golang.org/x/crypto/ssh for building an SSH server with fake shell, filesystem, and session recording
- STIX 2.1 standard for threat intelligence sharing, generating bundles compatible with MISP and OpenCTI
- Asciicast v2 format for terminal session recording, replayable in the browser via xterm.js

## Prerequisites

**Required knowledge:**
- Go fundamentals: goroutines, channels, interfaces, error handling. You should be comfortable writing concurrent Go programs
- Basic networking: TCP/IP, how clients connect to servers, what a protocol handshake looks like
- SQL basics: CREATE TABLE, INSERT, SELECT with JOINs. The project uses PostgreSQL but nothing exotic

**Tools you'll need:**
- Go 1.26+ (the project uses modern Go features)
- Docker and Docker Compose (for PostgreSQL, Redis, and the full stack)
- Node.js 20+ and pnpm (for the React frontend)

**Helpful but not required:**
- Familiarity with any of the six protocols (SSH, HTTP, FTP, SMB, MySQL, Redis) at the wire level
- Experience with MITRE ATT&CK framework
- React and TypeScript knowledge (for the dashboard)

## Quick Start

Start in the project directory. From the root of the repository:

```bash
cd PROJECTS/advanced/honeypot-network
```

Both routes below capture the same data. They differ in where the backend runs, and so in the ports you connect to.

### With Docker

```bash
just dev-up
```

This starts PostgreSQL, Redis, the backend and the dashboard. The dashboard loads at http://localhost:56722 and the API answers at http://localhost:8184. Connect with `ssh root@localhost -p 1262` and any password to see your first captured session. The ports of the other honeypots are in `dev.compose.yml`.

### With a local backend

```bash
# Build hive and put it on your PATH, also without Go on your machine
./install.sh

# Start only PostgreSQL and Redis with Docker, and wait until they answer
just dev-start --wait postgres redis

# Run the backend
hive serve

# In a second terminal, run the dashboard
cd frontend && pnpm install && pnpm dev
```

The terminal you installed from may not find `hive` yet. Open a new one in the project directory, or run the `export PATH=...` line that the installer prints, before `hive serve`.

Now nothing remaps the ports. The SSH honeypot is on port 2222, the API on port 8000, and the dashboard at http://localhost:5173. Recordings, the SSH host keys, and the GeoIP databases go to `data/` in the project directory.

On both routes the backend creates or updates the database schema when it starts, and downloads the GeoIP databases for the attack map (65 MB). There is no separate setup step. The map itself stays empty for now, because your own address is a private one and has no location.

## Project Structure

```
honeypot-network/
├── cmd/hive/              # CLI entry point
├── pkg/types/             # Shared domain types (Event, Session, IOC)
├── internal/
│   ├── sshd/              # SSH honeypot (shell, filesystem, commands)
│   ├── httpd/             # HTTP honeypot (WordPress, phpMyAdmin fakes)
│   ├── ftpd/              # FTP honeypot (auth capture, stored uploads)
│   ├── smbd/              # SMB honeypot (negotiate-only)
│   ├── mysqld/            # MySQL honeypot (wire protocol, query logging)
│   ├── redisd/            # Redis honeypot (RESP commands)
│   ├── event/             # Event bus + processor pipeline
│   ├── store/             # PostgreSQL + Redis persistence
│   ├── mitre/             # ATT&CK technique detection engine
│   ├── intel/             # IOC extraction, STIX export, blocklists
│   ├── api/               # REST + WebSocket dashboard API
│   └── ...                # config, geo, netutil, ratelimit, session, ui
├── frontend/              # React 19 + TypeScript dashboard
├── migrations/            # PostgreSQL schema (goose format, built into the binary)
├── infra/                 # Docker, nginx, Redis configs
├── learn/                 # You are here
└── compose.yml            # Production Docker Compose
```

## Next Steps

1. **Understand the concepts** - Read [01-CONCEPTS.md](./01-CONCEPTS.md) to learn honeypot theory, protocol emulation, and how MITRE ATT&CK mapping works
2. **Study the architecture** - Read [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) to see the event-driven design and data flow
3. **Walk through the code** - Read [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) for how each protocol is emulated
4. **Extend the project** - Read [04-CHALLENGES.md](./04-CHALLENGES.md) for ideas like adding Telnet, SMTP, or ML anomaly detection

## Common Issues

**SSH refuses to connect because the host key has changed**
```
WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!
```
Solution: The honeypot has new keys, for example because you deleted the Docker volume with the old ones. Make your client forget the old key with `ssh-keygen -R "[localhost]:1262"`, using the port you connect to.

**PostgreSQL connection refused**
Solution: A local backend expects the development database on port 53743. Start it with `just dev-start postgres redis`. To use another server, set `HIVE_DATABASE_URL`.

**Frontend WebSocket not connecting**
Solution: The Vite dev server proxies `/ws/*` to the backend. Make sure the backend is running on port 8000 before starting the frontend.

## Related Projects

If you found this interesting, check out:
- **SIEM Dashboard** (intermediate) - Builds the monitoring side that consumes data from tools like this
- **DLP Scanner** (intermediate) - Another detection tool, focused on data exfiltration patterns
- **AI Threat Detection** (advanced) - Adds machine learning to the analysis pipeline
