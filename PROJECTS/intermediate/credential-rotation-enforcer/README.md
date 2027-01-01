<!--
©AngelaMos | 2026
README.md
-->

```regex
 ██████╗██████╗ ███████╗
██╔════╝██╔══██╗██╔════╝
██║     ██████╔╝█████╗
██║     ██╔══██╗██╔══╝
╚██████╗██║  ██║███████╗
 ╚═════╝╚═╝  ╚═╝╚══════╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2327%20intermediate-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/credential-rotation-enforcer)
[![Crystal](https://img.shields.io/badge/Crystal-1.20+-black?style=flat&logo=crystal&logoColor=white)](https://crystal-lang.org)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-336791?style=flat&logo=postgresql&logoColor=white)](https://www.postgresql.org)

> Credential rotation enforcer written in Crystal. Tracks credentials, evaluates compile-time-checked policies, and executes the four-step rotation contract against AWS Secrets Manager, HashiCorp Vault, and local `.env` files, plus an emulated GitHub token API. Single binary, live TUI, bidirectional Telegram bot, tamper-evident audit log, signed compliance evidence export.

*This is a quick overview — security theory, architecture, and full walkthroughs are in the [learn modules](#learn). Operator setup lives in [CONFIGURATION.md](CONFIGURATION.md).*

## What It Does

- Policies as Crystal files in `policies/`, compiled into the binary (typo'd action symbols and bad credential property references fail `crystal build`; a missing field stops `cre` when it starts)
- Event bus — typed events fan out across Crystal channels; subscribers (audit, TUI, Telegram, log) react independently. Every rotator implements the same small interface, so the engine never needs to know which one it runs
- Four-step rotation contract (`generate → apply → verify → commit`) borrowed from AWS Secrets Manager's rotation Lambda template, dual-version safe under concurrent reads
- Three-layer tamper-evident audit log: SHA-256 hash chain + ratcheting HMAC-SHA256 + Ed25519-signed Merkle batches
- AEAD envelope encryption (AES-256-GCM, per-row DEKs wrapped by KEK, AAD-bound to the credential and its version, reserved `algorithm_id` byte for crypto agility)
- Handover before revocation: a new secret is stored encrypted, and written to the file named in the credential's `deliver_to` tag, before the old one is revoked. `cre secret show` prints a stored secret and records who asked
- Contained failures: a rotation that fails is tried again after 1 minute, then 2, then 4, up to 6 hours. Stopping the daemon finishes the rotation that is running. The daemon reports one that a crash cut off as soon as its 15 minutes are over, and the next rotation of that credential revokes the login it had stored together with the old one
- Hand-rolled live TUI (no external TUI framework — stdlib ANSI escapes only) with event-driven repaints coalesced to a tick interval
- Bidirectional Telegram bot — viewer tier (`/status`, `/queue`, `/history`, `/alerts`) + operator tier (`/rotate`)
- Compliance evidence export bundle (signed ZIP with audit log, Merkle batches, control mapping for SOC 2 / PCI-DSS / ISO 27001 / HIPAA)

## Quick Start

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/intermediate/credential-rotation-enforcer
shards install && shards build cre --release
./bin/cre demo
```

Or use the install script:

```bash
curl -fsSL https://raw.githubusercontent.com/CarterPerez-dev/Cybersecurity-Projects/main/PROJECTS/intermediate/credential-rotation-enforcer/scripts/install.sh | bash
```

The script needs no Crystal. If there is none, or only an old one, or if the build with yours fails, it downloads one for the build and deletes it afterwards. `shards build` and the `just` recipes below need [Crystal 1.20 or newer](https://crystal-lang.org/install/) on your machine.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available recipes.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

### Demo tiers

| Command | What it does |
|---|---|
| `just demo` | Tier 1: zero-deps SQLite + `.env` rotator (under 30s) |
| `just tui-demo` | Live TUI preview with synthetic events (8s, no setup) |
| `just demo-full` | Tier 2: Docker Compose with PG + LocalStack + Vault + fake-GH, one credential each |
| `just demo-cre check` | any `cre` command against that stack, from a second terminal |
| `just demo-full-down` | tears down the stack |

### Daemon usage

Policies are compiled in, and a fresh clone has none. Start from the example and rebuild:

```bash
cp policies/production.cr.example policies/production.cr
shards build cre --release
./bin/cre policy list
```

Without Crystal, run `./scripts/install.sh` instead of `shards build`. It compiles your policies into the `cre` on your PATH.

`cre run` and `cre watch` require two 32-byte secrets — the seed key for the audit-log HMAC ratchet and the KEK that wraps per-row data keys. Generate fresh values once and store them somewhere durable (password manager, secrets manager, sealed env file). A third one, `CRE_SIGNING_KEY_HEX`, signs audit batches and evidence bundles:

```bash
export CRE_HMAC_KEY_HEX=$(openssl rand -hex 32)
export CRE_KEK_HEX=$(openssl rand -hex 32)
export CRE_SIGNING_KEY_HEX=$(openssl rand -hex 32)
```

Then:

| Command | What it does |
|---|---|
| `cre run --db=sqlite:cre.db` | headless daemon |
| `cre watch --db=sqlite:cre.db` | daemon + live TUI, log lines go to `./cre-watch.log` |
| `cre check --db=sqlite:cre.db --output=json` | one-shot CI gate (no key required) |
| `cre rotate <credential-id>` | manual rotation (uses the same env-driven rotators as `run`) |
| `cre secret show <credential-id>` | prints the stored secret (recorded in the audit log) |
| `cre policy list` | lists the compiled policies |
| `cre audit verify` | hash chain + HMAC ratchet (+ Merkle if `--public-key` is given) |
| `cre audit public-key > audit_pubkey.hex` | the key your auditors need, sent apart from any bundle |
| `cre export --framework=soc2 --out=evidence.zip` | signed compliance bundle |
| `cre verify-bundle evidence.zip --public-key=audit_pubkey.hex` | offline check of a bundle |

`cre check` exits 1 when any credential violates its policy or matches more than one, and 78 when it could not check anything: no policy is compiled in, it was not pointed at a `cre` database, or the database does not answer. [CONFIGURATION.md](CONFIGURATION.md#exit-codes) lists the codes of the other commands. Without `--db`, every command uses `DATABASE_URL`, then `CRE_DB_PATH`, then `./cre.db`. `cre rotate` and `cre secret show` need `CRE_KEK_HEX` for the stored secret and `CRE_HMAC_KEY_HEX` for the audit log. `cre audit verify` needs `CRE_HMAC_KEY_HEX`.

## Flagship Rotators

| Rotator | What it talks to | Auth |
|---|---|---|
| AWS Secrets Manager | `secretsmanager.<region>.amazonaws.com`, for values that Secrets Manager alone defines | SigV4 (rolled from scratch in `src/cre/aws/signer.cr`) |
| HashiCorp Vault | `vault read database/creds/<role>` + lease revoke | `X-Vault-Token` |
| Local `.env` file | the file itself, replaced by an atomic rename with owner, group and mode kept | n/a |
| GitHub tokens (emulator only) | `docker/fake-github` | `Bearer <any value>` to create and delete tokens; `/user` only knows the tokens it has issued |

Three limits to know before you point it at something real:

- A `.env` file has to belong to the user that `cre` runs as, and the application reads it through the group. [CONFIGURATION.md](CONFIGURATION.md#files-that-cre-replaces) has the commands. If `cre` cannot keep the owner, the rotation fails and the file stays as it is.
- The AWS rotator replaces the value in Secrets Manager and nothing else. Use it for signing keys and shared tokens, not for a database password: the database would keep the old one.
- GitHub has no API that creates personal access tokens, so that rotator only demonstrates the contract. Track real tokens with a `:notify_only` policy.

A fifth rotator is one new file in `src/cre/rotators/` and three small edits: its kind in `src/cre/domain/credential.cr`, a branch in `src/cre/engine/rotation_worker.cr`, and a `require` plus the wiring in `src/cre/cli/bootstrap.cr`. The orchestrator, the scheduler and the subscribers stay as they are. [Challenge 1](learn/04-CHALLENGES.md) walks through it.

## Architecture

```
                       ┌──────────────────────────────────────┐
                       │       cre  (single Crystal binary)   │
                       │                                      │
   ┌────────────┐      │  ┌──────────────────────────────┐    │
   │ Scheduler  │─────►│  │       Typed Event Bus        │    │
   │ (fiber)    │      │  └──┬─────┬─────┬─────┬─────┬───┘    │
   └────────────┘      │     │     │     │     │     │        │
                       │  ┌──▼──┐ ┌▼────┐ ┌▼──┐ ┌▼──┐ ┌▼───┐  │
                       │  │Rot. │ │Audit│ │TUI│ │Tg │ │Pol.│  │
                       │  │Wrkr │ │Sub  │ │Sub│ │Bot│ │Eval│  │
                       │  └──┬──┘ └──┬──┘ └───┘ └───┘ └────┘  │
                       │     │       │                        │
                       │     ▼       ▼                        │
                       │  ┌──────────────────────────────┐    │
                       │  │  Persistence (PG / SQLite)   │    │
                       │  │  + 3-layer audit integrity   │    │
                       │  └──────────────────────────────┘    │
                       └──────────────────────────────────────┘
```

All long-lived components are fibers in one OS process. The bus is in-process (Crystal channels are nanosecond-scale) so the architectural overhead is essentially free. Each subscriber chooses what happens when it cannot keep up: `Wait` for the audit log (never drop, the rest of the daemon waits), `Block` for the rotation worker and Telegram (wait up to 5 seconds, although both take their events right away and work in another fiber), `Drop` for the policy evaluator (the next tick makes up for a missed one) and for the TUI and the structured log (best-effort).

## The Three-Layer Audit Log

```
   Layer 3 ─ Ed25519-signed Merkle batches  →  auditor verifies with public key only
   Layer 2 ─ HMAC ratchet (seed kept out of the database)  →  database access alone forges nothing
   Layer 1 ─ SHA-256 hash chain  →  any single-row tampering breaks forward chain
   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
   Postgres ─ append-only via TRIGGER, which a daemon role that owns no table cannot remove
```

`cre audit verify --public-key=PATH` walks all three layers and reports which (if any) is broken, a missing batch included. Without a public key it checks the first two and says that it left out the third.

No layer can see that entries were cut off the end of the log together with the batches over them. For that, `cre audit verify` prints how far the log is sealed; keep that line somewhere the database administrator cannot change it.

## Stack

**Language:** Crystal 1.20+

**Dependencies:** crystal-db (DB abstraction), crystal-pg (PostgreSQL), crystal-sqlite3 (SQLite). For development, webmock.cr (test HTTP mocks) and ameba (linter). AWS, Vault, GitHub and Telegram are called with the HTTP client of the standard library.

**Direct LibCrypto FFI** for AES-256-GCM AEAD (Crystal stdlib `OpenSSL::Cipher` lacks GCM auth_data/auth_tag) and Ed25519 signing (stdlib lacks high-level wrapper). Bindings live in `src/cre/crypto/aead.cr` and `src/cre/audit/signing.cr`.

**Testing:** stdlib `Spec` runner. `just ci` runs the formatter, the linter and about 1000 unit tests, none of which needs a server. Two of them start the emulated GitHub API with `python3`, and count as pending if there is no Python 3.10 or newer. `just db-up` starts a PostgreSQL in Docker, and `just test-integration` runs the integration tests against it. `just demo-full-check` starts the Docker stack and checks that every rotator completes a rotation against it.

## Configuration

Setup is fully env-var driven — no config file required. See **[CONFIGURATION.md](CONFIGURATION.md)** for the operator guide:

- Required env vars (`CRE_KEK_HEX`, `CRE_HMAC_KEY_HEX`, `DATABASE_URL`)
- Postgres with separate owner and daemon roles
- Per-rotator setup (AWS IAM policy, Vault token policy, delivery files)
- Telegram bot creation + chat-ID discovery
- systemd service unit with hardening directives
- Production security checklist

## Learn

This project includes step-by-step learning materials covering security theory, architecture, and implementation.

| Module | Topic |
|--------|-------|
| [00 - Overview](learn/00-OVERVIEW.md) | Prerequisites, quick start, three-tier demo path |
| [01 - Concepts](learn/01-CONCEPTS.md) | Rotation theory, real breaches, NIST/SOC2/PCI/ISO/HIPAA framework controls |
| [02 - Architecture](learn/02-ARCHITECTURE.md) | Event bus, rotators, persistence layers, three-layer audit integrity, AEAD envelope |
| [03 - Implementation](learn/03-IMPLEMENTATION.md) | Code-level walkthrough; where to look in source for each concept |
| [04 - Challenges](learn/04-CHALLENGES.md) | 10 ranked extension challenges (PG ALTER USER, Slack, ML-KEM, OpenTimestamps, SPIFFE, JIT broker, etc.) |

## License

AGPL 3.0
