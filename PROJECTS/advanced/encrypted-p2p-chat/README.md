```ruby
██████╗ ██████╗ ██████╗      ██████╗██╗  ██╗ █████╗ ████████╗
██╔══██╗╚════██╗██╔══██╗    ██╔════╝██║  ██║██╔══██╗╚══██╔══╝
██████╔╝ █████╔╝██████╔╝    ██║     ███████║███████║   ██║
██╔═══╝ ██╔═══╝ ██╔═══╝     ██║     ██╔══██║██╔══██║   ██║
██║     ███████╗██║         ╚██████╗██║  ██║██║  ██║   ██║
╚═╝     ╚══════╝╚═╝          ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%233-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/encrypted-p2p-chat)
[![Python](https://img.shields.io/badge/Python-3.13+-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org)
[![SolidJS](https://img.shields.io/badge/SolidJS-1.9-4F88C6?style=flat&logo=solid&logoColor=white)](https://www.solidjs.com)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)
[![Docker](https://img.shields.io/badge/Docker-ready-2496ED?style=flat&logo=docker)](https://www.docker.com)
[![Signal Protocol](https://img.shields.io/badge/Signal_Protocol-E2EE-3A76F0?style=flat)](https://signal.org/docs/)

> End-to-end encrypted chat between two people, built on Signal's X3DH and Double Ratchet, with passkeys instead of passwords.

*This is a quick overview. Security theory, architecture, and full walkthroughs are in the [learn modules](#learn).*

## What It Does

- X3DH key agreement and the Double Ratchet, written in TypeScript on the browser's own WebCrypto. The server cannot read messages, but it knows who writes to whom and when
- Forward secrecy, break-in recovery, and messages that still open when they arrive late or out of order
- Passkey sign-in (WebAuthn) that always asks for a PIN or biometric, with no passwords anywhere
- Safety numbers that two people can compare. When a contact's keys change, you are warned, and a message that was on its way is held back until you send it again. A message sent with other keys than the contact was using is marked, and a chat closes if the server puts somebody else behind it
- Messages pushed over WebSocket from a SurrealDB live query, with encrypted history that loads page by page
- Presence, typing indicators, read receipts, and unread counts
- Keys, sessions, and message text kept in one IndexedDB database per account, and erased when you sign out

Several tabs of one browser share the same keys. A second browser does not: it creates its own identity and takes the account over. The first one can then neither read new messages nor send any until you reload it, which takes the account back. So an account works in one browser at a time.

## Quick Start

You need Docker with the Compose plugin, [`just`](https://github.com/casey/just), and `openssl`, which most systems already have.

```bash
just start
```

Open `http://localhost:38180`. The first start builds the images and writes a `.env` file with fresh random passwords.

To try a conversation on your own, register the second person in another browser or a private window. Two tabs of one browser share one sign-in.

`just dev-start` runs the development stack, with hot reload, on `http://localhost:38181`.

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see all available commands.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Stack

**Backend:** Python 3.13, FastAPI, PostgreSQL 18 + SQLModel, SurrealDB 4, Redis 8, Alembic

**Frontend:** SolidJS 1.9, TypeScript, Vite 8, Tailwind CSS v4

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
