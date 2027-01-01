<!--
©AngelaMos | 2026
00-OVERVIEW.md
-->

# Credential Rotation Enforcer - Overview

A Crystal daemon that **tracks** credentials, **enforces** rotation policies as code, and **executes** the four-step rotation contract against AWS Secrets Manager, HashiCorp Vault, and local `.env` files. A fourth rotator runs the same contract against an emulated GitHub token API. Single binary. Live TUI. Bidirectional Telegram bot. Tamper-evident audit log. Signed compliance evidence export.

## What This Project Demonstrates

| Concept | What you'll see in the code |
|---|---|
| Statically-validated policy DSL | `src/cre.cr` requires `policies/**`, so every policy file is compiled into the binary; single-symbol enum args (`enforce :rotate_immediately`) and `match {}` block typos fail `crystal build`. Splat-symbol args (`notify_via :telegram, :slack`) and missing required fields raise `BuilderError` at policy registration time. Either way, a misformed policy never reaches a running daemon. |
| Event bus | Typed events fan out across Crystal channels; each subscriber (audit, TUI, Telegram, log) says which events it wants and what happens when it cannot keep up |
| 4-step rotation contract | `generate -> apply -> verify -> commit`, dual-version safe (AWSCURRENT / AWSPENDING analog), with rollback on failure between apply and commit |
| Tamper-evident audit log | SHA-256 hash chain + ratcheting HMAC-SHA256 + Ed25519-signed Merkle batches (3 independent layers of integrity) |
| AEAD envelope encryption | AES-256-GCM with per-row DEKs wrapped by a KEK; AAD-bound to the credential's id and kind and to the version id; reserved `algorithm_id` byte for crypto agility |
| Hand-rolled live TUI | ANSI escapes only (no `crysterm` dependency); event-driven repaints coalesced to a tick interval; works against any IO so it's testable |

## Prerequisites

- Crystal **1.20.0+** (see `https://crystal-lang.org/install/`)
- For Tier 1 demo: nothing else
- For Tier 2 demo: Docker + Docker Compose
- For Tier 3 (real cloud): AWS account, Vault server
- For the unit tests: Python 3.10 or newer, if you want to run the two that start the emulated GitHub API. Without it they count as pending

## Three-Tier Demo Path

Each tier teaches a different lesson. Run them in order to see the system evolve.

### Tier 1 - Zero Deps

```
$ git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
$ cd Cybersecurity-Projects/PROJECTS/intermediate/credential-rotation-enforcer
$ shards install && shards build cre
$ ./bin/cre demo
```

What you'll see:
- A temp `.env` file with `API_KEY=oldvalue-aaa`
- A simulated 60-day-old credential that violates a 30-day policy
- Live narration of all 4 rotation steps
- The same `.env` file with a fresh random `API_KEY=...` value
- Audit chain verification confirming integrity

Runtime: under 1 second.

### Tier 2 - Docker Compose

```
$ just demo-full
```

Brings up: PostgreSQL 18, LocalStack (AWS Secrets Manager), HashiCorp Vault dev mode, an emulated GitHub token API in Python. CRE connects to all four and rotates one credential through each rotator, again every minute. Demonstrates real network calls, real auth (SigV4 to LocalStack, token to Vault, bearer to fake-GitHub), real persistence to Postgres, real append-only audit triggers.

`docker/demo/demo.sh` does the setup, and reading it shows what each rotator needs: a secret in Secrets Manager, a Vault role that creates logins in Postgres, the files that receive the new secrets, and a row per credential (`docker/demo/seed.sql`). The policy is in `docker/demo/cre_demo.cr`, which builds a binary of its own, `bin/cre-demo`.

While the daemon runs, look at it from a second terminal:

```
$ cat tmp/demo/app.env tmp/demo/database-login.json
$ just demo-cre audit verify
$ just demo-full-down          # when you are done
```

After the second minute, compare the login in `database-login.json` with the one before. Vault has dropped the old user from Postgres.

The services listen on 127.0.0.1 only, on ports 47132 (Postgres), 47566 (LocalStack), 47700 (GitHub) and 47820 (Vault). If one is taken, set `CRE_DEMO_PG_PORT`, `CRE_DEMO_AWS_PORT`, `CRE_DEMO_GITHUB_PORT` or `CRE_DEMO_VAULT_PORT`.

Setup time: ~2 minutes (mostly image pulls).

### Tier 3 - Real Cloud

`cre run` and `cre watch` refuse to start without two 32-byte secrets:

```
export CRE_HMAC_KEY_HEX=$(openssl rand -hex 32)   # audit log seed key
export CRE_KEK_HEX=$(openssl rand -hex 32)        # envelope KEK
export CRE_SIGNING_KEY_HEX=$(openssl rand -hex 32)  # signs audit batches and evidence bundles
```

They also enforce nothing until you give them a policy. Copy the example, adapt it and rebuild:

```
cp policies/production.cr.example policies/production.cr
shards build cre --release
./bin/cre policy list
```

If you installed `cre` with `scripts/install.sh` and have no Crystal, run the script again instead of `shards build`. It compiles your policies into the `cre` on your PATH.

Then set the AWS and Vault env vars from `CONFIGURATION.md`, and run `cre run` headless or `cre watch` for the live TUI. Without `CRE_SIGNING_KEY_HEX`, the daemon still runs but skips Layer 3 of the audit log, and `cre export` refuses to write a bundle that nobody could trace back to you.

## Subcommand Cheat Sheet

| Command | Purpose |
|---|---|
| `cre run` | Headless daemon (production / systemd) — requires `CRE_HMAC_KEY_HEX` + `CRE_KEK_HEX` |
| `cre watch` | Engine + live TUI in one process — same env requirements |
| `cre check` | One-shot policy eval for CI: exit 0 without violations, 1 with, 78 when nothing could be checked |
| `cre rotate <id>` | Manual rotation of a single credential — uses the same env-driven rotators as `cre run`; recorded in the audit log under your account, so it requires both keys |
| `cre secret show <id>` | Print the stored secret of a credential; each call is recorded in the audit log, so it requires both keys |
| `cre policy list` | List compiled-in policies |
| `cre policy show <name>` | Inspect one policy in detail |
| `cre export --framework=soc2` | Generate signed compliance evidence ZIP |
| `cre audit verify` | Hash chain + HMAC ratchet (Merkle layer adds when `--public-key=PATH` or `CRE_AUDIT_PUBLIC_KEY_HEX`) |
| `cre audit public-key` | Print the public key that batches and bundles verify under |
| `cre verify-bundle <zip> --public-key=PATH` | Offline check of an evidence bundle (sha256 + manifest sig + chain + Merkle) |
| `cre migrate` | Create or upgrade the database schema, as the role that owns it |
| `cre demo` | Tier 1 zero-deps demo |
| `cre tui-demo` | 8-second TUI preview using synthetic events (no daemon, no DB) |
| `cre version` | Print version |

## Where to Read Next

- **Architecture** -> `02-ARCHITECTURE.md` (event bus, persistence, crypto layers)
- **Concepts** -> `01-CONCEPTS.md` (rotation theory, NIST/SOC2 framework controls, real breaches)
- **Code walkthrough** -> `03-IMPLEMENTATION.md` (key functions, where to make changes)
- **Extension ideas** -> `04-CHALLENGES.md` (add a 5th rotator, ML-KEM hybrid wrap, web UI)
