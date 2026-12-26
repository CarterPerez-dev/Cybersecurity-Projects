```regex
██╗  ██╗ ██████╗ ███╗   ██╗███████╗██╗   ██╗███╗   ██╗███████╗████████╗
██║  ██║██╔═══██╗████╗  ██║██╔════╝╚██╗ ██╔╝████╗  ██║██╔════╝╚══██╔══╝
███████║██║   ██║██╔██╗ ██║█████╗   ╚████╔╝ ██╔██╗ ██║█████╗     ██║
██╔══██║██║   ██║██║╚██╗██║██╔══╝    ╚██╔╝  ██║╚██╗██║██╔══╝     ██║
██║  ██║╚██████╔╝██║ ╚████║███████╗   ██║   ██║ ╚████║███████╗   ██║
╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═══╝╚══════╝   ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2326-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/honeypot-network)
[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?style=flat&logo=go&logoColor=white)](https://go.dev)
[![React](https://img.shields.io/badge/React-19-61DAFB?style=flat&logo=react&logoColor=black)](https://react.dev)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Live Demo](https://img.shields.io/badge/Live-honeypot--network.carterperez--dev.com-green?style=flat&logo=googlechrome)](https://honeypot-network.carterperez-dev.com/)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat&logo=docker)](https://www.docker.com)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-15_Techniques-orange?style=flat)](https://attack.mitre.org/)

> Multi-protocol honeypot network that simulates six real services, captures attacker behavior, maps to MITRE ATT&CK, extracts IOCs, and visualizes everything through a real-time dashboard.

*This is a quick overview. Security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- Simulates 6 services: SSH (fake shell with 25+ commands), HTTP (WordPress/phpMyAdmin fakes), FTP (PASV and EPSV file capture), SMB (negotiate), MySQL (wire protocol), Redis (RESP)
- Captures every attacker interaction: credentials, commands, file uploads, scanning patterns, tool fingerprints
- Maps behavior to 15 MITRE ATT&CK techniques across 8 tactics with single-event and sliding-window detection
- Extracts IOCs (IPs, URLs, domains, user-agents) with confidence scoring and deduplication
- Looks up the country, city, and network of each attacker in free databases that it downloads and renews itself
- Exports threat intelligence as STIX 2.1 bundles and firewall blocklists (iptables, nginx deny, plain text, CSV)
- Records SSH sessions in asciicast v2 format, replayable in the browser via xterm.js
- Streams events in real time via WebSocket to a React dashboard with attack maps, MITRE heatmaps, and session replay

## Quick Start

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/advanced/honeypot-network
docker compose -f dev.compose.yml up -d
```

On the first start the backend compiles inside its container, creates the database schema, and downloads the databases for the attack map (65 MB, no account needed). The dashboard then loads at `http://localhost:56722`, or try the live demo at [honeypot-network.carterperez-dev.com](https://honeypot-network.carterperez-dev.com/). Connect to the SSH honeypot to see your first captured session:

```bash
ssh root@localhost -p 1262
```

Use any password. Run commands like `ls`, `cat /etc/passwd`, `wget http://example.com/payload.sh`, and watch events stream into the dashboard.

This stack accepts connections from your own machine only. `HONEYPOT_ADDRESS=0.0.0.0` opens the six honeypots to your network, and nothing else. If the port of the dashboard, the API or a database is taken, pick another with `FRONTEND_HOST_PORT`, `API_HOST_PORT`, `POSTGRES_HOST_PORT` or `REDIS_HOST_PORT`. FTP transfers use the ports 21380-21399, or the range in `FTP_PASSIVE_PORTS`, and `FTP_PASSIVE_IP` is the address that PASV clients on other machines need. `SMB_ENABLED=false` switches off a honeypot, and the other five have a variable of the same kind.

For a deployment, set the database password and the ports in `.env` and start the production stack:

```bash
cp .env.example .env
docker compose up -d
```

There the dashboard is on port 7119, and everybody who can reach the host can reach the honeypots, SSH on port 2211. For FTP transfers, open the ports 21280-21299 too and set `HIVE_FTP_PASSIVE_IP` to the public address of the host. The settings of the two stacks have different names, so the `.env` of a deployment does not change the development stack.

> [!WARNING]
> The dashboard has no login, and it shows captured passwords. It therefore listens on 127.0.0.1 only. From another machine, open an SSH tunnel to the host with `ssh -L 7119:127.0.0.1:7119 you@your-server` and browse to `http://localhost:7119`. The optional Cloudflare tunnel (`just tunnel-start`) puts the dashboard on the internet, so add an access policy there unless everybody may read it.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Architecture

```
                    ┌─────────────────────────────────────────────┐
    Attackers       │              Hive Backend                   │
                    │                                             │
  ┌──────┐         │  ┌──────┐  ┌──────┐  ┌──────┐  ┌──────┐   │
  │ SSH  │────2222──│──│ sshd │  │ httpd│  │ ftpd │  │ smbd │   │
  │Client│         │  └──┬───┘  └──┬───┘  └──┬───┘  └──┬───┘   │
  └──────┘         │     │         │         │         │        │
  ┌──────┐         │  ┌──┴───┐  ┌──┴───┐                        │
  │MySQL │────3307──│──│mysqld│  │redisd│                        │
  │Client│         │  └──┬───┘  └──┬───┘                        │
  └──────┘         │     │         │                             │
                   │     ▼         ▼                             │
                   │  ┌─────────────────┐                        │
                   │  │    Event Bus    │  (fan-out pub/sub)      │
                   │  └────────┬────────┘                        │
                   │           │                                 │
                   │     ┌─────┴─────┐                           │
                   │     │ Processor │  (4 worker goroutines)    │
                   │     │  GeoIP    │                           │
                   │     │  MITRE    │                           │
                   │     │  IOCs     │                           │
                   │     │  Store    │                           │
                   │     └─────┬─────┘                           │
                   │           │                                 │
                   │  ┌────────┴────────┐                        │
                   │  │      Feed       │  (processed events)    │
                   │  └───┬─────────┬───┘                        │
                   │      │         │                            │
                   │      │   ┌─────┴─────┐                      │
                   │      │   │ Forwarder │  (Redis stream)      │
                   │      │   └───────────┘                      │
                   │  ┌───┴─────────────┐                        │
                   │  │   WebSocket     │  /ws/events            │
                   │  │   REST API      │  Chi router :8000      │
                   │  └─────────────────┘                        │
                   └──────────────┬──────────────────────────────┘
                                  │
                   ┌──────────────┴──────────────────┐
                   │         Frontend                │
                   │   React 19 + TypeScript         │
                   │   Dashboard • Events • Sessions │
                   │   MITRE Heatmap • Intel Export   │
                   └─────────────────────────────────┘
```

## Services

| Service | Port | Protocol | Interaction Depth |
|---------|------|----------|-------------------|
| SSH | 2222 | x/crypto/ssh | Full shell with filesystem, 25+ commands, session recording |
| HTTP | 8080 | net/http | WordPress/phpMyAdmin fakes, vulnerability path traps, scanner and exploit detection, broken requests kept as raw text |
| FTP | 2121 | Raw TCP | AUTH + PASV/EPSV data channel, uploads stored with SHA-256 and MD5 (1MB cap) |
| SMB | 4450 | Raw TCP | NetBIOS framing + negotiate response, SMB1/SMB2 detection |
| MySQL | 3307 | Raw TCP | Binary wire protocol greeting, login hash for offline cracking, query handling |
| Redis | 6380 | Raw TCP | RESP protocol, PING/AUTH/INFO/CONFIG/SET/GET/KEYS |

## Stack

**Backend:** Go 1.26, Chi v5, nhooyr.io/websocket, pgxpool (PostgreSQL), go-redis, zerolog, Cobra CLI

**Frontend:** React 19, TypeScript, Vite 6, SCSS (OKLCH tokens), TanStack Query v5, Zustand, Recharts, react-leaflet, xterm.js

**Infrastructure:** Docker Compose, PostgreSQL 18, Redis 8, nginx reverse proxy, multi-stage builds

## API

| Endpoint | Description |
|----------|-------------|
| `GET /api/health` | Health check with version and sensor ID |
| `GET /api/stats/overview` | Total events, events by service, active sessions |
| `GET /api/stats/countries` | Event counts by country |
| `GET /api/stats/credentials` | Top captured username/password pairs |
| `GET /api/events` | Paginated events with IP filtering |
| `GET /api/sessions` | Paginated session list |
| `GET /api/sessions/{id}` | Session summary with command count and techniques |
| `GET /api/sessions/{id}/events` | Everything captured in one session, paginated, oldest first |
| `GET /api/sessions/{id}/replay` | Asciicast v2 recording for session replay |
| `GET /api/attackers` | Paginated attacker list with geo and tool info |
| `GET /api/geo/credits` | Text and link to credit each source of the stored locations |
| `GET /api/mitre/techniques` | Techniques the detector can report |
| `GET /api/mitre/heatmap` | Technique detection counts for heatmap |
| `GET /api/iocs` | Paginated IOC list |
| `GET /api/iocs/export/stix` | STIX 2.1 bundle export |
| `GET /api/iocs/export/blocklist` | Blocklist export (plain, iptables, nginx, csv) |
| `WS /ws/events` | Real-time event stream |

## MITRE ATT&CK Coverage

Hive detects 15 techniques across 8 tactics:

| Tactic | Techniques |
|--------|------------|
| Reconnaissance | T1595 |
| Initial Access | T1078, T1133, T1190 |
| Execution | T1053.003, T1059.004 |
| Credential Access | T1110 |
| Discovery | T1016, T1046, T1057, T1082, T1083 |
| Lateral Movement | T1021.004 |
| Command and Control | T1105 |
| Impact | T1496 |

Detection uses two strategies: single-event pattern matching (program in a shell command, or exploit string in a web request → technique) and multi-event sliding windows (5+ auth attempts in 5 minutes → T1110 Brute Force, 3+ distinct services in 60 seconds → T1046 Network Service Discovery, reported once per window). The heatmap shows these techniques and no others, so an empty cell means that nothing was seen, not that nothing looks for it.

## CLI

```bash
hive serve                       # Apply pending migrations and start all services
hive serve --config hive.yml     # Custom config file
hive migrate up                  # Apply database migrations only
hive migrate down                # Rollback last migration
hive migrate status              # Show migration status
hive keygen                      # Replace the SSH host keys, serve uses them from its next start on
```

## Configuration

Settings come from a YAML file, `config.yaml` unless `--config` names another one. The file is optional, and these environment variables override it:

| Variable | Default | Description |
|----------|---------|-------------|
| `HIVE_SENSOR_ID` | `hive-01` | Sensor identifier |
| `HIVE_SENSOR_REGION` | `local` | Where the sensor runs |
| `HIVE_SSH_ENABLED` | `true` | Enable SSH honeypot |
| `HIVE_SSH_PORT` | `2222` | SSH listen port |
| `HIVE_HTTP_ENABLED` | `true` | Enable HTTP honeypot |
| `HIVE_HTTP_PORT` | `8080` | HTTP listen port |
| `HIVE_FTP_ENABLED` | `true` | Enable FTP honeypot |
| `HIVE_FTP_PORT` | `2121` | FTP listen port |
| `HIVE_FTP_PASSIVE_PORTS` | `21280-21299` | Ports for FTP transfers. Clients must reach them under the same numbers |
| `HIVE_FTP_PASSIVE_IP` | | IPv4 address that PASV replies name. Needed behind NAT and in Docker, where hive itself only sees a private one |
| `HIVE_SMB_ENABLED` | `true` | Enable SMB honeypot |
| `HIVE_SMB_PORT` | `4450` | SMB listen port |
| `HIVE_MYSQL_ENABLED` | `true` | Enable MySQL honeypot |
| `HIVE_MYSQL_PORT` | `3307` | MySQL listen port |
| `HIVE_REDIS_ENABLED` | `true` | Enable Redis honeypot |
| `HIVE_REDIS_PORT` | `6380` | Redis listen port |
| `HIVE_API_HOST` | `127.0.0.1` | Address the dashboard API listens on. The Docker stacks use every address of the container |
| `HIVE_API_PORT` | `8000` | Dashboard API listen port |
| `HIVE_CORS_ORIGINS` | `http://localhost:5173,http://localhost:3000` | Browser origins that may call the API, separated by commas |
| `HIVE_DATABASE_URL` | `postgres://hive:hive@localhost:53743/hive?sslmode=disable` | PostgreSQL connection string |
| `HIVE_REDIS_URL` | `redis://localhost:16329` | Redis server for the event stream |
| `HIVE_REDIS_PASSWORD` | | Password for that Redis server |
| `HIVE_SSH_HOSTKEY_PATH` | `data/hostkey_ed25519` | Ed25519 host key. The RSA and ECDSA keys are stored next to it |
| `HIVE_REPLAY_DIR` | `data/replays` | Directory for SSH session recordings |
| `HIVE_GEOIP_DIR` | `data/geoip` | Directory for the databases of [countries and networks](#countries-and-networks) |
| `HIVE_LOG_LEVEL` | `info` | Log level (debug, info, warn, error) |

Other settings exist only in the file, such as how long a client may stay silent and how hive uses its databases. These are the defaults:

```yaml
timeouts:
  login: 1m                    # to log in, counted from the connection
  idle: 5m                     # after that, for FTP, MySQL and Redis
  transfer: 1m                 # for one FTP upload or listing
ssh:
  timeout: 30m                 # after the login, for SSH
database:
  pool_min: 2                  # connections that stay open
  pool_max: 10                 # connections at the same time
  conn_timeout: 30s            # to connect to PostgreSQL
  idle_timeout: 5m             # until an unused connection is closed
stream:
  stream_key: honeypot:events  # name of the Redis stream
  max_len: 100000              # events it keeps, approximately
```

Hive does not start if the file contains a setting it does not know, so a typing error cannot go unnoticed.

### Countries and Networks

To show where attackers come from, hive needs two databases: one for the location of an address and one for the network it belongs to. It downloads the free ones from [DB-IP](https://db-ip.com/db/lite.php) when it starts (65 MB, 135 MB on the disk) and renews them when they are 30 days old, even if it runs for months. That needs no account and no setup.

The first start waits for the download, but for 30 seconds at most. If a download fails, the log says so, and hive tries again every hour. Until then it uses the files it has. Without any, everything else works, and all events count under the country `unknown`.

An address from a private network has no location either. That includes your own when you try hive out on your machine, so the map stays empty until somebody connects from the internet.

DB-IP publishes its data under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) and wants a link on every page that shows it. The dashboard has one below the map and on the pages of the attackers.

If you have a [MaxMind account](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/), you can use GeoLite2-City and GeoLite2-ASN instead. Download them in the `mmdb` format and copy them into the same directory:

```bash
docker compose cp GeoLite2-City.mmdb backend:/data/geoip/
docker compose cp GeoLite2-ASN.mmdb backend:/data/geoip/
docker compose restart backend
```

For the development stack, write `docker compose -f dev.compose.yml` instead of `docker compose`. Outside Docker, set `HIVE_GEOIP_DIR` to the directory that holds your files. Hive prefers a file from MaxMind to the one from DB-IP, but it does not update that file for you. From then on, the dashboard credits MaxMind. The link to DB-IP stays as well if hive has used its databases before, because the locations that are already stored come from there.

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
├── learn/                 # Learning modules
└── compose.yml            # Production Docker Compose
```

## Learn

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites, quick start, project structure |
| [01 - Concepts](learn/01-CONCEPTS.md) | Honeypot theory, protocol emulation, MITRE ATT&CK, IOC types |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | Event-driven design, data flow, design patterns |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | SSH shell emulation, MySQL wire protocol, FTP state machine |
| [04 - Challenges](learn/04-CHALLENGES.md) | Add Telnet/SMTP, deploy to VPS, ML anomaly detection |

## Common Issues

**SSH refuses to connect because the host key has changed**
```
WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!
```
The honeypot has new keys, either because the old ones were deleted together with their Docker volume or because of `hive keygen`. Make your client forget the old key with `ssh-keygen -R "[localhost]:1262"`, using the port you connect to. To keep the identity of a sensor, back up `hostkey_ed25519`, `hostkey_rsa` and `hostkey_ecdsa`. They are in `data/`, and in the Docker stacks in `/data/` of the backend container.

**PostgreSQL connection refused**
Outside Docker, hive expects the development database on port 53743. Start it with `docker compose -f dev.compose.yml up -d postgres redis`. To use another server, set `HIVE_DATABASE_URL`.

**Frontend WebSocket not connecting**
The Vite dev server proxies `/ws/*` to the backend. Make sure the backend is running on port 8000 before starting the frontend. If the production dashboard is behind a proxy of yours that changes the `Host` header, add the address you open in the browser to `HIVE_CORS_ORIGINS`.

**FTP listings and uploads time out**
The transfer uses a second connection to one of the ports in `HIVE_FTP_PASSIVE_PORTS`, so the firewall has to let them through. If only clients that use PASV fail, set `HIVE_FTP_PASSIVE_IP`.

## Legal Disclaimer

This tool is designed for authorized security research and educational purposes. Deploying honeypots on networks you do not own or control may violate local laws and regulations. Before deploying:

- Ensure you have authorization from network owners
- Check your cloud provider's acceptable use policy (some prohibit honeypots)
- Be aware that honeypots collect attacker data, which may include personal information subject to privacy regulations (GDPR, CCPA)
- Do not use captured data for offensive purposes
- If deploying on a public IP, understand that you are inviting connections from potentially hostile actors

The authors are not responsible for misuse of this software.

## License

AGPL 3.0
