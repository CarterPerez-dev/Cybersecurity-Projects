# Binary Analysis Tool: Overview

## What This Is

AXUMORTEM is a static binary analysis engine that parses ELF, PE, and Mach-O executables, runs them through a six-pass analysis pipeline, and produces a threat score with MITRE ATT&CK technique mapping. Upload a binary, get back a full breakdown: headers, imports, strings, entropy, disassembly, and a 0-100 threat score.

## Why This Matters

Binary analysis is the first thing that happens when a suspicious file lands on an analyst's desk. Every malware triage workflow starts here: what format is it, what does it import, is it packed, what strings leak intent.

The attack on SolarWinds, discovered in December 2020, came as an update. One of its files, `SolarWinds.Orion.Core.BusinessLayer.dll`, contained the SUNBURST backdoor: almost 4,000 lines of code in a class with an inconspicuous name, its strings compressed and encoded in Base64. SolarWinds had signed the file without noticing.

In 2017, the installer of CCleaner 5.33 reached an estimated 2.27 million users with a backdoor inside. Cisco Talos noticed it because a test version of its exploit detection raised an alarm. A function in the startup code of the program had been changed. It now decrypted a DLL in memory and started it before CCleaner itself.

In March 2023, it was the desktop client of 3CX, a company that said at the time that more than 600,000 others used its products. A changed `ffmpeg.dll` read encrypted code from another file, `d3dcompiler_47.dll`, which still had its signature from Microsoft.

All three came from the vendor and were signed. What they did became clear only when someone took the files apart, and that is what this project does: it reads a program without running it.

## What You'll Learn

**Security concepts:**
- How ELF, PE, and Mach-O binary formats work at the byte level
- What entropy tells you about packing, encryption, and obfuscation
- How YARA rules detect malware families, packers, and evasion techniques
- How threat scoring systems quantify risk from static indicators
- MITRE ATT&CK technique identification from API imports

**Technical skills:**
- Building a modular analysis pipeline with dependency-ordered passes
- Parsing binary formats with the `goblin` crate
- x86/x86_64 disassembly and control flow graph construction
- YARA rule compilation and scanning with `yara-x`
- Shannon entropy calculation and classification
- Full-stack architecture: Rust/Axum backend with React/TypeScript frontend

**Tools and techniques:**
- Rust workspace organization with multiple crates
- Axum HTTP framework with multipart file uploads
- SQLx queries with bound parameters against PostgreSQL
- React 19 with TanStack Query for async data fetching
- Zod schema validation on the frontend
- Docker Compose for production and development environments

## Prerequisites

**Required knowledge:**
- Comfortable reading Rust (ownership, traits, enums, pattern matching)
- Basic understanding of how executables work (sections, headers, linking)
- Familiarity with web APIs (REST, JSON, HTTP status codes)
- React/TypeScript fundamentals (components, hooks, routing)

**Helpful but not required:**
- x86 assembly (the disassembly module will teach you the basics)
- YARA rule syntax (covered in the concepts module)
- Malware analysis experience (this project is designed to build that skill)

**Needed tools:**
- Docker and Docker Compose
- Rust 1.95 or newer (for local development)
- Node.js 26 and pnpm (for frontend development). Recent releases of 22 and 24 work as well
- `just` command runner (optional but recommended)

## Quick Start

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/intermediate/binary-analysis-tool

cp .env.example .env
docker compose up -d
```

Visit `http://localhost:22784` and upload a binary. For a small program that only prints a line, such as `backend/crates/axumortem-engine/tests/fixtures/hello_elf`, the top of the page shows:

```
hello_elf                    ELF   x86_64   15.46 KB
0   BENIGN   / 100 THREAT SCORE
```

For development with hot reload, stop the production stack first, because both take their Nginx port from `.env`:

```bash
docker compose down
docker compose -f dev.compose.yml up -d
```

With `just`, these are `just down` and `just dev-start`. The `dev-` recipes read `.env.development` instead of `.env`, so create it first with `cp .env.example .env.development`.

| Address | What answers |
|---------|--------------|
| `http://localhost:15723` | Vite. It reloads the page when you change the frontend, and passes `/api` on to the backend |
| `http://localhost:36968` | The backend. Try `curl http://localhost:36968/api/health` |
| `http://localhost:22784` | Nginx in front of both, as in production. The port is `NGINX_HOST_PORT` in the env file; without an env file it is 58495 |

Both stacks publish their ports on `127.0.0.1` only.

## Project Structure

```
binary-analysis-tool/
├── backend/
│   └── crates/
│       ├── axumortem-engine/          # Core analysis library
│       │   └── src/
│       │       ├── lib.rs             # Engine entry — orchestrates all passes
│       │       ├── types.rs           # BinaryFormat, Architecture, RiskLevel enums
│       │       ├── context.rs         # AnalysisContext — carries results between passes
│       │       ├── pass.rs            # AnalysisPass trait + PassManager (topo sort)
│       │       ├── yara.rs            # YARA scanner with 14 built-in rules
│       │       ├── formats/           # ELF, PE, Mach-O parsers
│       │       └── passes/            # The six analysis passes
│       │           ├── format.rs      # 1. Binary format detection
│       │           ├── imports.rs     # 2. Import/export extraction
│       │           ├── strings.rs     # 3. String extraction + categorization
│       │           ├── entropy.rs     # 4. Shannon entropy + packing detection
│       │           ├── disasm.rs      # 5. x86/x86_64 disassembly + CFG
│       │           └── threat.rs      # 6. Threat scoring (8 categories, 100pt max)
│       │
│       └── axumortem/                 # HTTP server
│           └── src/
│               ├── main.rs            # Axum server with graceful shutdown
│               ├── worker.rs          # Runs each analysis in its own process
│               ├── routes/            # upload, analysis retrieval, health check
│               ├── db/                # PostgreSQL models, queries, migrations
│               └── middleware/        # CORS configuration
│
├── frontend/
│   └── src/
│       ├── api/                       # Zod schemas, React Query hooks
│       ├── core/                      # Axios client, error handling, router, formatting
│       ├── pages/
│       │   ├── landing/               # Drag-drop upload interface
│       │   └── analysis/              # Tabbed results (overview, headers, imports, ...)
│       └── config.ts                  # Risk level colors, route definitions
│
├── infra/                             # Dockerfiles and the Nginx configuration
├── test-specimens/                    # Small programs to upload, with their C sources
├── compose.yml                        # Production: nginx + backend + postgres
├── dev.compose.yml                    # Development: nginx + vite + backend + postgres
├── cloudflared.compose.yml            # Adds a Cloudflare tunnel to production
└── justfile                           # Command runner recipes
```

## Next Steps

| Next | Topic |
|------|-------|
| [01 - Concepts](01-CONCEPTS.md) | Binary format internals, entropy theory, YARA rules, threat modeling |
| [02 - Architecture](02-ARCHITECTURE.md) | Pass pipeline design, data flow, component interactions |
| [03 - Implementation](03-IMPLEMENTATION.md) | Code walkthrough with real snippets from each pass |
| [04 - Challenges](04-CHALLENGES.md) | Build extensions: new passes, new formats, dashboards |

## Common Issues

**The page opens on the server, but not from another computer:**
The ports are published on `127.0.0.1` only. Put a reverse proxy on the same machine in front of `http://localhost:22784`. Or use a Cloudflare tunnel: route it to `http://nginx:80`, set `CLOUDFLARE_TUNNEL_TOKEN` in `.env`, and start it with `just tunnel-start`. Both open the tool to everyone who can reach the address, and it has no login of its own.

**Frontend can't reach the API:**
In development mode, Vite passes `/api` requests on to the address in `VITE_API_TARGET`, which `dev.compose.yml` sets to the backend container. If you run `pnpm dev` outside of Docker, the address is `http://localhost:36968`, where the development stack publishes the backend. In both cases, check that the backend answers with `curl http://localhost:36968/api/health`.

**The backend logs `password authentication failed for user "axumortem"`:**
PostgreSQL stores the password when it creates its volume and ignores `POSTGRES_PASSWORD` afterwards. Set the variable back to the old value, or change the stored password with `ALTER USER axumortem PASSWORD '...'`.

**`/api/upload` answers with status 413:**
The file is larger than `MAX_UPLOAD_SIZE`, which is 50 MB unless `.env` says otherwise. Nginx and the backend both read this value when they start. The analysis of a larger file needs more memory, so raise `ANALYSIS_MEMORY_LIMIT` along with it for files above 100 MB.

**`/api/upload` answers with `ANALYSIS_FAILED`:**
Each analysis runs in its own process with 384 MB of memory and 60 seconds of time, and two run at once. The message says which limit the file hit. Raise `ANALYSIS_MEMORY_LIMIT` or `ANALYSIS_TIMEOUT` in `.env` if you trust the file. The analyses that run at the same time have to fit into the 1 GB that `compose.yml` gives the backend.

**The threat score says UNKNOWN:**
At least one pass that feeds the score failed, usually because the file is truncated or malformed. The overview tab lists each failed pass with its reason. The passes that finished keep their results.

**The overview says OUTDATED ANALYSIS:**
The analysis was made before the rules or the scoring of the engine changed. The server does not keep uploaded files, so it cannot repeat the analysis by itself. Upload the file again and the new result replaces the old one under the same address.

**The DISASM tab says that disassembly is not available:**
Only x86 and x86_64 code is disassembled. For ARM and AArch64 binaries, all other passes complete normally.

## Related Projects

| Project | Connection |
|---------|------------|
| [Network Traffic Analyzer](../../../beginner/network-traffic-analyzer/) | Captures traffic that binary analysis can correlate with C2 communication |
| [SIEM Dashboard](../../siem-dashboard/) | Ingests analysis results as security events for centralized monitoring |
| [Encrypted P2P Chat](../../../advanced/encrypted-p2p-chat/) | Uses cryptographic primitives that binary entropy analysis would flag |
