<!-- ©AngelaMos | 2026 -->
<!-- README.md -->

```json
████████╗██╗     ███████╗███████╗██████╗
╚══██╔══╝██║     ██╔════╝██╔════╝██╔══██╗
   ██║   ██║     ███████╗█████╗  ██████╔╝
   ██║   ██║     ╚════██║██╔══╝  ██╔═══╝
   ██║   ███████╗███████║██║     ██║
   ╚═╝   ╚══════╝╚══════╝╚═╝     ╚═╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2334-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/intermediate/ja3-ja4-tls-fingerprinting)
[![Rust](https://img.shields.io/badge/Rust-edition%202024-CE412B?style=flat&logo=rust&logoColor=white)](https://www.rust-lang.org)
[![JA4+](https://img.shields.io/badge/JA4%2B-JA3%20%C2%B7%20JA4%20%C2%B7%20JA4H%20%C2%B7%20JA4X%20%C2%B7%20JA4T-4B7BEC?style=flat)](https://github.com/FoxIO-LLC/ja4)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)

---

[![Live demo](https://img.shields.io/badge/demo-mkultraalumni.com-9b59b6?style=flat&logo=cloudflare&logoColor=white)](https://mkultraalumni.com)

> A passive TLS fingerprinting sensor in Rust. Point it at a capture file or a live interface and it computes the JA3, JA4, JA4S, JA4H, JA4X, and JA4T fingerprints of every handshake, matches them against a local intelligence database, and flags the things a fingerprint alone cannot hide: a TLS stack that disagrees with its own User-Agent, a brand-new fingerprint, a client that rotates its identity to evade a blocklist. It reads TCP and the TLS hidden inside QUIC initial packets, and it never sends a byte.

## Why fingerprint TLS

When a client opens a TLS connection, the very first message it sends, the ClientHello, is a detailed self-description: which TLS versions it supports, which cipher suites in which order, which extensions, which elliptic curves. A browser, a Go program, a Python script, and a piece of malware each assemble that message differently, because each is built on a different TLS library configured a different way. The ClientHello travels in the clear, before any encryption is negotiated, so a passive observer who never decrypts anything can still read it.

A fingerprint is a hash of those choices. The same software produces the same fingerprint on every connection, so a fingerprint that is on a blocklist today catches the same malware family tomorrow even if its IP, its domain, and its certificate all changed. That is the idea behind JA3, published by Salesforce in 2017, and JA4, its 2023 successor from FoxIO that fixed the one weakness that eventually killed JA3 for browser traffic: when Chrome started shuffling its extension order on every connection, JA3, which hashes extensions in wire order, produced a fresh hash every time. JA4 sorts first, so the shuffle changes nothing.

This project builds the whole sensor around that idea. A program that reads whatever strangers send must not be the hole they come in through, so the fingerprinting core forbids `unsafe`, and the capture path is bounded so an adversarial packet cannot exhaust memory. Every kind of fingerprint is pinned to values that were published or computed by somebody else.

## What Works Today

The tool fingerprints real captures, decrypts real QUIC, matches against real public threat feeds, and raises alerts. The tests replay vendored captures through the whole pipeline, and they start the real `tlsfp` binary to check its reports, the dashboard server, and what the installer leaves behind.

**Fingerprints**
- **JA3 / JA3S** (MD5 of the ClientHello / ServerHello field list), kept because public malware feeds still speak JA3 and because watching it collapse next to JA4 is the clearest way to see why JA4 exists
- **JA4 / JA4S** (the FoxIO TLS client and server fingerprint, sorted cipher and extension lists), the headline fingerprint, stable under extension shuffling
- **JA4H** the HTTP client fingerprint, from a cleartext request's method, version, header order, cookies, and accept-language
- **JA4X** the X.509 fingerprint, from the issuer, subject, and extension object identifiers of a certificate, which clusters certificates minted by one toolchain
- **JA4T / JA4TS** the TCP-stack fingerprint, from the SYN's window size, options, MSS, and window scale, which catches a tool wearing a browser's TLS clothing while its OS speaks with a different TCP accent
- GREASE values stripped from every list, so the deliberate noise a modern client inserts never changes its fingerprint

**Capture**
- Reads `pcap` and `pcapng` files, and captures live from an interface through `libpcap`. `setcap` can give the binary the one capability that takes, so nobody has to run it as root. It drops no privileges itself: started with `sudo`, it stays root
- A reassembly layer rebuilds each direction of each TCP conversation, surviving reordering, retransmission, and overlap, so a ClientHello split across segments still fingerprints
- A connection that reuses the addresses and ports of an earlier one is read like any other, also when the capture holds no SYNs, and SYNs forged in the middle of a handshake do not make the sensor lose it
- Every request on an HTTP connection gets its own JA4H, not only the first one, however long the client is silent in between and also when the connection is older than the capture. The TLS handshake inside a proxy's `CONNECT` tunnel is read as well
- Requests that are not quite well formed are read the way web servers read them, so a stray line break does not hide one
- Bounded by construction: a flow cap, an idle timeout, per-stream byte ceilings, and one 64 MiB budget for all reassembly buffers together, so no traffic can make the sensor's memory grow without limit
- Says what it could not read: frames skipped and why, segments the capture cut short, handshakes left incomplete, HTTP requests that make no sense, and streams with bytes missing at the start or between two requests
- Whatever a client puts into a server name or a User-Agent is printed with its control characters escaped, so it cannot forge a line of output or drive your terminal

**QUIC**
- Decrypts the QUIC Initial packets of both sides to read the ClientHello and the ServerHello inside. All of their keys derive from the Destination Connection ID the client picked, per RFC 9001 (QUIC v1) and RFC 9369 (QUIC v2), so this takes no secret
- Reassembles CRYPTO frames across packets, so a QUIC ClientHello spread over several initials still yields a `q`-transport JA4, and the answer to it a `q`-transport JA4S

**Intelligence**
- A bundled SQLite database seeded from three vendored feeds with no network call: abuse.ch SSLBL, the Salesforce `osx-nix` JA3 list, and a small curated set of C2 frameworks, malware, today's browsers, and curl, Wget, Python, Go, and Node.js (**307 fingerprints**). They come with the program: after an update, the first command that may write to a seeded database brings them up to date
- An import for FoxIO's own list, [`ja4plus-mapping.csv`](https://github.com/FoxIO-LLC/ja4/blob/main/ja4plus-mapping.csv), which the installer downloads if it can reach it. It is a small list, with 66 rows in December 2026: browsers, libraries, devices, operating systems, and a few malware families. Every value is checked on the way in, and the import reports what it leaves out and why
- What malware has in common with ordinary software is not taken for proof, and neither is a note that mentions malware. The name of a program or a classification accuses only if it holds nothing but names of malware, words for malware, and a few words that go with them. Any other one that mentions malware leaves a doubt: an exact match is then suspicious and never benign, however many harmless programs have the same fingerprint, so that a person looks at it, and only another entry can make it malicious. A fingerprint listed for malware and for a harmless program is kept as both, which makes a match suspicious and not malicious. The same goes for a request that a list knows by its headers alone, because any program with the same HTTP library writes it, and for a certificate that Java's `keytool` makes for anybody. And a handshake that Windows sends for any program is filed under Windows, whatever malware a list names it after
- Exact lookups, scored into a verdict with a threat score and a confidence. A JA4 that is in no feed but differs from a listed one only in its extensions is a near match, which can look suspicious but never malicious. One that shares just the cipher list is shown without a verdict
- Whoever may only read the database, such as the one of a sensor that runs as root, can look things up in it and open the dashboard on it all the same

**Detection**
- Six rules that run as a capture streams: `known_bad` (a feed hit), `ua_mismatch` (the headline: a client that tells a server it is a browser and shakes hands with it like a script), `os_mismatch` (a SYN that disagrees with the OS the User-Agent on its connection claims), `first_seen`, `fp_rotation`, and `monoculture`
- A contradiction is one alert per address and hour, not one per connection. `ua_mismatch` can only name the scripts and tools the database knows, and importing FoxIO's list adds a few more of them
- A history of a fixed size, so a sensor can run for years: the newest million observations of clients, which take about 300 MB, and as many fingerprints and alerts
- A forensic `--report` mode that reads a whole capture and prints one ranked summary, folding in intelligence and detection automatically whenever the database is present. It says so when no rule could run, and a run in which a check failed does not end with status 0
- A web dashboard ([live demo](https://mkultraalumni.com)) that streams events and alerts over Server-Sent Events, fed by a replayed capture, a live interface, or an external sensor tailing the same database

See [`learn/CONFORMANCE.md`](learn/CONFORMANCE.md) for the exact published vector each fingerprint is pinned to, and every deliberate scope boundary.

## Quick Start

```bash
curl -fsSL https://angelamos.com/tlsfp/install.sh | bash
```

The installer builds the release binary, puts `tlsfp` on your PATH, seeds the intelligence database, and adds FoxIO's list to it. The build needs Rust 1.85 or newer; if yours is older, missing or cannot build it, the installer downloads one for this build only and deletes it afterwards. Two things in its last lines are worth reading. If it had to change your PATH, only new terminals pick that up, so there is an `export PATH=...` command that makes the current one find `tlsfp` too. And they say what came of FoxIO's list, which is a download that can fail without stopping the rest, with the command that imports it again. Pass `--live` to also grant the capability that live capture needs. Then point it at a capture:

```bash
# Fingerprint every handshake in a capture, one line each
tlsfp pcap traffic.pcapng

# Seed the threat feeds once, then match and run the detection rules
tlsfp intel seed
tlsfp pcap traffic.pcapng --report

# Add the list of FoxIO, or bring the copy in the database up to date
curl -fsSLo ja4plus-mapping.csv https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv &&
    tlsfp intel import ja4plus-mapping.csv

# Watch an interface in real time, matching and detecting as it goes
sudo setcap cap_net_raw=eip "$(command -v tlsfp)"
tlsfp live eth0 --intel --detect
```

A single fingerprint line looks like this, a Chrome handshake to a Google host:

```
1675707151.805 192.168.1.168:50112 -> 142.251.16.94:443 client_hello ja4=t13d1516h2_8daaf6152771_e5627efa2ab1 ja3=1c258ebef8eee2dfa3df6d8d07285af9 sni=clientservices.googleapis.com alpn=h2
```

> [!TIP]
> This project uses [`just`](https://github.com/casey/just) as a command runner. Type `just` to see every recipe. `just bench` runs the throughput benchmarks; `just up` brings up the dashboard in Docker.
>
> Install: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Learn

This project ships a full teaching track. Read it in order, or jump to what you need.

| Doc | What it covers |
|-----|----------------|
| [`learn/00-OVERVIEW.md`](learn/00-OVERVIEW.md) | What TLS fingerprinting is, why it works, and a 10-minute tour |
| [`learn/01-CONCEPTS.md`](learn/01-CONCEPTS.md) | The ClientHello, JA3 vs JA4, GREASE, evasion, QUIC, passive capture, grounded in real intrusions |
| [`learn/02-ARCHITECTURE.md`](learn/02-ARCHITECTURE.md) | The three-crate split, the capture pipeline, the intelligence store, the threat model |
| [`learn/03-IMPLEMENTATION.md`](learn/03-IMPLEMENTATION.md) | A code walkthrough from a raw frame to a scored alert, and the reassembly and bounding patterns |
| [`learn/ALGORITHMS.md`](learn/ALGORITHMS.md) | How each fingerprint is computed byte by byte, and how a QUIC initial is decrypted |
| [`learn/CONFORMANCE.md`](learn/CONFORMANCE.md) | The published vector each fingerprint is pinned to, and every deliberate scope boundary |
| [`learn/04-CHALLENGES.md`](learn/04-CHALLENGES.md) | Extension ideas from beginner to expert |

## Architecture

Three crates, in a strict dependency line. The engine knows nothing about databases or networks; the intelligence store knows nothing about capture; the binary wires them together.

```
   pcap / pcapng file        live interface (libpcap)       QUIC initial
            │                         │                          │
            └─────────────┬───────────┴──────────────────────────┘
                          │  raw link-layer frames
                          ▼
   ┌────────────────────────────────────────────────────┐
   │  tlsfp-core   the engine, no I/O, forbids unsafe    │
   │  decode → flow reassembly → TLS/HTTP/QUIC → hash    │
   │  ja3 · ja4 · ja4h · ja4x · ja4t · parse · quic      │
   └───────────────────────┬────────────────────────────┘
                           │  FingerprintEvent
   ┌───────────────────────┴────────────────────────────┐
   │  tlsfp-intel   the judgement, a bundled SQLite DB   │
   │  match (exact + JA4 fuzzy) → score → detection rules │
   │  matcher · seed · import · detect · history · signal │
   └───────────────────────┬────────────────────────────┘
                           │  MatchReport + Alert
   ┌───────────────────────┴────────────────────────────┐
   │  tlsfp   the binary: CLI + web dashboard            │
   │  pcap · live · serve (axum + SSE) · intel · report   │
   └────────────────────────────────────────────────────┘
```

**Design decisions:** the engine forbids `unsafe` outright, so a malformed packet can never be more than a parse error. The store is deliberately synchronous, because a lookup is one indexed query and a capture is a plain loop; the async runtime lives only in the web server, where concurrent readers actually need it. JA3 uses MD5 because that is what the original definition and every public JA3 feed use, and reproducing those feed hashes is the whole point of keeping it. The QUIC decryption uses no secret because the initial keys of both sides are derived from a Connection ID that travels in the clear.

## Build and Test

The binary links against `libpcap`, whether or not it ever captures live, so every build needs the development files of that library: `libpcap-dev` on Debian and Ubuntu, `libpcap-devel` on Fedora. The installer takes care of it.

```bash
cargo build --release            # the shipped binary → target/release/tlsfp
cargo test --workspace           # 718 unit + integration tests, and 2 that need the right to capture
just test-frontend               # the dashboard, against messages a real server sent
cargo bench -p tlsfp-core        # criterion throughput benchmarks
just clippy                      # clippy::pedantic, warnings as errors
just fmt-check                   # rustfmt
```

The JA3 tests build the hellos behind the strings Salesforce published and take their MD5; the JA4 tests reproduce the FoxIO cipher, extension, and TCP section vectors; the QUIC tests derive the initial keys of both sides and match RFC 9001 Appendix A (v1) and RFC 9369 Appendix A (v2) byte for byte. The reassembly tests cut random streams into random segments, deliver them in any order, and expect the stream back; where segments overlap, the first copy of a byte has to stay. The JA4X parser walks certificates an attacker can craft, so property tests hand it valid ones that were damaged.

Two speeds matter, and they are far apart:

- **The engine alone**, which is what the benchmarks replay vendored captures through, computes 240,000 to 400,000 fingerprints per second on one core of a busy server.
- **With a database**, every fingerprint is also matched, recorded, and checked by the detection rules. On the same server, `tlsfp pcap --report` then manages about 5,000 per second. Size a live sensor that runs with `--detect` by this number.

## The Dashboard

**In Docker**, without a Rust or Node.js toolchain on the host:

```bash
just up                          # production: http://localhost:11790
just dev-up                      # development, with hot reload: http://localhost:48418
```

Both stacks start nginx, which serves the dashboard, and the backend, which seeds the feeds and replays a vendored capture in a loop, so there is something to see at once. A comment in [`compose.yml`](compose.yml) says how to watch real traffic instead. They can run side by side. Their ports are only open to this machine, and `just ports` picks new ones if one of them is taken. Settings are optional: production reads `.env` and development reads `.env.development`, and the first recipe that needs one of them copies it from [`.env.example`](.env.example).

The production image is a multi-stage build that compiles the release binary in a Rust builder and ships only the binary plus the built dashboard assets behind nginx. The development stack bind-mounts the source, rebuilds the backend when it changes, and runs `pnpm install` on startup, so an added package is always present after a restart.

**Without Docker**, the installed binary serves it. It comes without the dashboard, which has to be built once and needs Node.js and pnpm:

```bash
just build-frontend              # writes frontend/dist
tlsfp serve 127.0.0.1:47080 --replay testdata/pcap/tls-handshake.pcapng --loop
```

`tlsfp serve` looks for `frontend/dist` in the folder it is started in, and `--web` names another one. When there is no dashboard in it, the server says so in its log and on every page, and only the API under `/api` works.

## Project Structure

```
ja3-ja4-tls-fingerprinting/
├── Cargo.toml                    # the 3-crate virtual workspace
├── crates/
│   ├── tlsfp-core/               # the engine: no I/O, forbids unsafe
│   │   ├── src/
│   │   │   ├── parse/            # TLS record, ClientHello, ServerHello, certificate readers
│   │   │   ├── pipeline/         # decode → flow reassembly → TLS/HTTP → event
│   │   │   ├── ja3.rs            # JA3 / JA3S (the dead-but-still-fed MD5 fingerprint)
│   │   │   ├── ja4.rs            # JA4 / JA4S (the headline sorted fingerprint)
│   │   │   ├── ja4h.rs           # JA4H (the HTTP request fingerprint)
│   │   │   ├── ja4x.rs           # JA4X (the X.509 certificate fingerprint)
│   │   │   ├── ja4t.rs           # JA4T / JA4TS (the TCP-stack fingerprint)
│   │   │   ├── reassembly.rs     # puts the bytes of TCP segments and QUIC frames in order
│   │   │   ├── quic.rs           # QUIC initial decryption (RFC 9001 + RFC 9369)
│   │   │   ├── grease.rs         # the GREASE value table and the strip
│   │   │   ├── der.rs            # the minimal DER reader JA4X needs
│   │   │   ├── printable.rs      # escapes text from the wire before it is printed
│   │   │   └── registry.rs       # version codes and extension constants
│   │   ├── benches/fingerprint.rs# criterion throughput benchmarks
│   │   └── tests/                # KAT + integration: ja3, ja4, ja4x, parse, recognition, reassembly, connections, requests, limits
│   ├── tlsfp-intel/              # the judgement: a bundled SQLite store
│   │   ├── src/
│   │   │   ├── schema.rs         # the migrations
│   │   │   ├── seed.rs           # the three vendored feeds, compiled in
│   │   │   ├── import.rs         # reads FoxIO's list and checks every value in it
│   │   │   ├── accusation.rs     # whether a text in a list accuses, leaves a doubt, or does not mention malware
│   │   │   ├── matcher.rs        # exact + JA4 fuzzy lookup, scored into a verdict
│   │   │   ├── detect.rs         # the six detection rules
│   │   │   ├── history.rs        # what the rules remember of earlier connections
│   │   │   ├── signal.rs         # the User-Agent / OS heuristics the rules read
│   │   │   ├── reader.rs         # asks a database that somebody else may be writing to
│   │   │   ├── resting.rs        # opens a write-protected database, beside a sensor or without one
│   │   │   └── model.rs          # FpKind, Category, Verdict, the report types
│   │   ├── seeds/                # the vendored CSV feeds
│   │   └── tests/                # the detection rules, real clients, what Windows, Go, keytool, and Synapse send by default, the size of the history, what an import makes of a list, several sensors on one database, reading one that is write-protected or locked
│   └── tlsfp/                    # the binary
│       ├── src/
│       │   ├── cli.rs            # the clap command tree
│       │   ├── checks.rs         # opens the store, and matches and detects for every command
│       │   ├── live.rs           # the libpcap capture thread and the async bridge
│       │   ├── report.rs         # the forensic --report builder
│       │   ├── serve.rs          # the axum dashboard + SSE stream
│       │   └── shutdown.rs       # ends a run on ctrl-c or SIGTERM
│       └── tests/                # the real binary: reports, coverage, imports, a write-protected database, terminal output, pipes, live capture, the dashboard server, the installer, the just recipes
├── frontend/                     # the anti-design dashboard (Vite + React 19)
├── compose.yml                   # the production stack, and dev.compose.yml next to it
├── testdata/pcap/                # vendored captures, the integration fixtures
├── testdata/clients/             # recorded handshakes of browsers, curl, Wget, Python, Go, and Node.js
├── testdata/certificates/        # a certificate as Java's keytool makes them
├── install.sh                    # the one-shot curl-able installer
└── justfile                      # every recipe
```

## License

[AGPL 3.0](LICENSE). The JA4+ methods other than JA4 itself belong to FoxIO, whose license only covers non-commercial use and applies next to the AGPL. The vendored threat feeds under `crates/tlsfp-intel/seeds/` keep their original licenses. FoxIO's list is not in this repository and stays under FoxIO's terms. `tlsfp intel stats` shows the license next to every feed in the database, and [`NOTICE.md`](NOTICE.md) has the details of all of them.
