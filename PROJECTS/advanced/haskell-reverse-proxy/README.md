<!-- ©AngelaMos | 2026 -->
<!-- README.md -->

```json
 █████╗ ███████╗███╗   ██╗███████╗██████╗ ██████╗ ██╗███████╗
██╔══██╗██╔════╝████╗  ██║██╔════╝██╔══██╗██╔══██╗██║██╔════╝
███████║█████╗  ██╔██╗ ██║█████╗  ██████╔╝██████╔╝██║███████╗
██╔══██║██╔══╝  ██║╚██╗██║██╔══╝  ██╔══██╗██╔══██╗██║╚════██║
██║  ██║███████╗██║ ╚████║███████╗██████╔╝██║  ██║██║███████║
╚═╝  ╚═╝╚══════╝╚═╝  ╚═══╝╚══════╝╚═════╝ ╚═╝  ╚═╝╚═╝╚══════╝
```

[![Cybersecurity Projects](https://img.shields.io/badge/Cybersecurity--Projects-Project%20%2343-red?style=flat&logo=github)](https://github.com/CarterPerez-dev/Cybersecurity-Projects/tree/main/PROJECTS/advanced/haskell-reverse-proxy)
[![Haskell](https://img.shields.io/badge/Haskell-GHC%209.10.3-5D4F85?style=flat&logo=haskell&logoColor=white)](https://www.haskell.org)
[![Inference](https://img.shields.io/badge/inference-pure%20Haskell-4B7BEC?style=flat)](#the-bot-detector)
[![Model](https://img.shields.io/badge/model-LightGBM%20v4%20text-6D4AFF?style=flat)](https://lightgbm.readthedocs.io)
[![Deps](https://img.shields.io/badge/FFI-none-8B5CF6?style=flat)](#what-it-refuses-to-do)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)

> Ᾰenebris is a security-first reverse proxy written in pure Haskell. It terminates TLS 1.2 and 1.3 with SNI, load balances across a health-checked backend pool, relays WebSockets and server-sent events without buffering them, and screens every request with a web application firewall, plus rate limits, an IP jail, GeoIP rules and a honeypot when you configure them. It also contains the part most proxies hand to a vendor: a bot detector that evaluates a gradient-boosted model itself, in-process, with no FFI, no Python sidecar, no API call and no model server. The model is a LightGBM text-format file. The tree walk, the sigmoid, the probability calibration and the Isolation Forest gate are all Haskell. The detector is a library so far: the `aenebris` binary does not load a model yet. That step and everything else that is planned but not built is in the [Roadmap](#roadmap).

## Why a proxy, and why Haskell

Every reverse proxy is a parser sitting in front of something valuable, which is exactly the shape of software that keeps producing critical CVEs. HTTP/2 Rapid Reset (CVE-2023-44487) turned a protocol feature into a DDoS primitive against the entire edge of the internet from August 2023 on. Request smuggling keeps resurfacing because two parsers disagree about where a message ends. These are not exotic failures. They are what happens when a hot path has to be both fast and exactly right about untrusted bytes. No language rules that out: [the Haskell HTTP/2 library](https://github.com/kazu-yamamoto/http2/issues/93) under this proxy needed a fix for Rapid Reset too.

Haskell is an unusual answer and a defensible one. The request path is mostly pure functions over immutable data, concurrency is STM rather than hand-rolled locking, and the places where state genuinely has to be mutable are small and named. More to the point, a verdict is a sum type, for the WAF and the bot detector alike. There is no "unknown" branch that silently falls through to allow, because an incomplete case match is a compile error.

The second reason is the bot detector itself. Commodity bot management is a subscription and an opaque score. Aenebris reads a model you trained, and refuses one that it does not fully understand.

## The request path

```
client -> TLS -> connection limit -> framing check -> HTTPS redirect
       -> rate limit -> memory shed -> IP jail -> geo / ASN -> honeypot
       -> early-data gate -> WAF -> route -> route rate limit -> backend
```

Each stage either answers the request itself or hands it on, so an address in the jail never reaches the WAF, and a request that the WAF refuses never reaches a backend. The framing check and the WAF are always on, and so is the early-data gate unless `ddos.early_data_reject` is `false`. The connection limit, the redirect, the rate limits, the memory shed, the jail, the geo rules and the honeypot exist only when the config asks for them.

## Quick Start

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/advanced/haskell-reverse-proxy
just setup      # builds the dependencies and makes test certificates
just backend    # a test backend on port 8000, leave it running
```

Then, in a second terminal:

```bash
just run        # builds the proxy and starts it on port 8081
```

And in a third:

```bash
curl http://localhost:8081/
```

The first `just setup` compiles every dependency, which takes a while. [Requirements](#requirements) lists what has to be installed before it. `just install` puts the binary into `~/.local/bin`, and `aenebris examples/config.yaml` then does the same as `just run`.

A minimal config is a listener, an upstream and a route:

```yaml
version: 1

listen:
  - port: 38443
    tls:
      cert: examples/certs/localhost.crt
      key: examples/certs/localhost.key

upstreams:
  - name: web
    servers:
      - host: "127.0.0.1:41080"
        weight: 1
    health_check:
      path: /health
      interval: 10s

routes:
  - host: "example.com"
    paths:
      - path: /
        upstream: web
        rate_limit: 100/minute
```

Every port is a key in the config. The examples listen on 8080, 8081 and 8443, the test backends on 8000 to 8002, and the two servers of the WebSocket demo on 48203 and 48204. `config-advanced.yaml` is the exception: a template for ports 80 and 443 that needs your own certificate and backends.

- A route matches the `Host` header in any case. A `host` without a port matches whatever port the client used. One with a port, such as `"example.com:38443"`, matches only that port and is tried first.
- A `rate_limit` on a path covers the requests of one client address to that path. At the top level of the file it covers one client address and one path class: `/api/users` and `/api/orders` are both in the class `/api`.
- `strategy` on an upstream is `round_robin`, `weighted_round_robin` or `least_connections`. Only the second looks at the weights, and it is the default when they differ. The third picks the server with the fewest open requests and WebSockets.
- A `health_check` asks every server of the upstream for `path` and pauses for `interval` before the next round. The interval is a time from `1s` to `24h`, such as `10s` or `5m`. Anything but a `200` within 2 seconds is a failure. Three failures in a row take a server out of the rotation, and two good answers in a row bring it back. The servers of an upstream without a `health_check` always stay in.
- `redirect_https: true` on a plain listener sends every visitor to the port of the first TLS listener in the file, or to 443 when there is none. If visitors reach HTTPS under another number, for example through a Docker port mapping, put that number into `redirect_port` on the same listener.
- `security_headers` at the top level picks the [set of response headers](#security-headers) that the proxy adds.

Startup stops with the reason when the file has

- a key that the proxy does not know, or one that stands twice in the same section
- a second entry for the same host, path or SNI domain
- a `rate_limit` that is not a count per second, minute or hour, or an `interval` that is not such a time
- an unknown `strategy`, `security_headers`, `honeypot` action or `geo` action
- a certificate or key file that does not exist, a TLS key that does not belong to its certificate, or one that the proxy cannot sign with

## What it does

**Proxying and transport**
- TLS 1.2 and 1.3 with SNI-selected credentials, strong cipher suites only, built on `crypton-x509`. The key of a certificate has to be RSA, ECDSA on P-256, Ed25519 or Ed448. The TLS library cannot sign with a key on P-384, P-521 or any other curve
- Virtual-host and path routing to named upstreams
- Round-robin, weighted round-robin and least-connections load balancing over an STM backend pool, with active health checks that eject and readmit servers
- WebSockets relayed as they come once the backend has accepted the upgrade. A refusal is relayed like any other response, and nothing the client sends after it reaches the backend unchecked
- Responses relayed piece by piece as the backend sends them, whatever their size: files, chunked bodies and server-sent events. One header field may be up to 60,000 bytes long. A response with a longer one becomes a `502`
- HTTP/2, with the `RST_STREAM` limit that Rapid Reset made necessary: the server library closes a connection that resets more than four streams in a second
- Keep-alive upstream connection pool for `GET`, `HEAD` and `OPTIONS` requests without a body. Every other request gets a connection of its own, because one that is lost on a connection the backend has just closed cannot be sent a second time safely

**Defense**
- A framing check ahead of every other stage. A request whose method, target, host, header fields or length could mean something else to another HTTP/1.1 server gets a `400` and goes no further. An HTTP/1.1 connection is closed after that, because what follows may be the rest of the same request. `chunked` is the only `Transfer-Encoding` it lets through, and not beside a `Content-Length`. Another one gets a `501`. Warp, the server library, refuses part of these itself, and the proxy sees to it that they are answered and logged like the rest
- Token-bucket rate limiting per client address, by route path and by path class
- Four independent limits, the same on plain and TLS listeners: a `425` for a request that a TLS terminator in front has marked as early data and that is neither a `GET` nor a `HEAD`, a `503` for new requests while the live heap is above 70% of `ddos.memory_shed_bytes` (or the share in `ddos.memory_shed_high_water`), an IP jail whose entries expire, and a limit on open connections per client address
- A from-scratch WAF: a rule ADT, an OWASP-shaped pattern set, and an engine that adds up the severities of the rules that match and refuses the request at a threshold. The log names the rules
- JA4H request fingerprinting for HTTP/1.1 and HTTP/2. The backend finds the fingerprint of each request in its `X-JA4H` header, and a value that the client sends under that name is dropped
- GeoIP rules that refuse countries, and a request count per network that logs or jails the networks you flag once they reach a threshold
- A honeypot for the paths that scanners ask for, such as `/.env`. It answers them itself, with a `404` or a generated maze of links, logs the visitor and can jail the address

## Security headers

The proxy adds these to every response that does not carry them already, its own refusals and redirects included. A header that the backend sends is left alone, because a browser applies every policy it receives, and a second and stricter one would break the page.

| `security_headers` | Added |
|---|---|
| `default` | `Content-Security-Policy` without inline or third-party scripts, no framing, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `X-XSS-Protection`; over TLS also `Strict-Transport-Security` for 30 days and `Expect-CT` |
| `strict` | The same with `default-src 'none'`, `no-referrer` and two years of HSTS with `preload` |
| `testing` | Allows inline scripts and framing by the same site, five minutes of HSTS, no `Expect-CT` |
| `off` | Nothing |

Every set but `off` removes `X-Powered-By` and hides what the backend says in `Server`: `default` and `testing` name Aenebris there, `strict` names nothing. With `off` both headers are relayed, and a response without a `Server` header gets `Server: Aenebris`. An application with inline scripts and no policy of its own needs `testing` or `off`, or better, its own `Content-Security-Policy`.

## The bot detector

A library for now. `src/Aenebris/ML/` holds the whole way from a request to a verdict and the tests run it, but no config key loads a model, so the binary does not score requests.

- 28 features of a request in one strict record: which headers of a browser are missing, whether those present agree with each other, their order, the shape of the path and the query, markers in the `User-Agent`, and the country and network of the address
- A pure-Haskell parser for the LightGBM v4 text format, correct down to the `decision_type` byte, categorical split bitmaps, negative child-index leaf encoding and the sigmoid parameter that lives inside the `objective=` line
- A tree walk that routes every value as LightGBM does, missing values and unknown categories included. The tests compare its scores with those LightGBM 4.6.0 gives for the same rows, which `scripts/regen_lgbm_fixture.py` writes
- Probability calibration as a first-class choice: Platt scaling for small calibration sets, isotonic regression by pool-adjacent-violators once you have enough samples
- An Isolation Forest scorer (Liu et al. 2008) used as an escalation gate, not a weighted blend. Traffic in the ambiguous band gets a second opinion; anomalous escalates to block, otherwise it gets challenged
- A `Decision` of `Human`, `Bot` or `Challenge`, with operator-overridable responses and an optional `X-Aenebris-ML-Decision` header for debugging

## Time limits

| Waiting for | Limit |
|---|---|
| A backend to accept the connection and start its answer | 30 s, then the client gets a `504` |
| The next piece of a response that has a `Content-Length` | 30 s, then the response is cut off |
| The next event or chunk of a stream | 1 hour, then the stream is cut off |
| The next byte on a WebSocket, from either side | 1 hour, then the connection is closed |
| A client to send or accept the next piece of a body | 35 s, then the connection is closed |
| Any traffic on an HTTP/2 connection | 35 s, then the connection is closed |

There is no limit on how long a transfer takes as a whole. All of these are in `defaultTimeoutConfig` in `src/Aenebris/Connection.hs`.

`ddos.slowloris_seconds` replaces the 35 seconds of the last two, but no client gets more than 60 seconds for a piece. With 30 or less the proxy turns HTTP/2 off and says so at startup, because the connection could close while the backend still has time to answer.

An event source should send a comment line (`:`) every 20 seconds or so. It keeps an HTTP/2 connection open, and the proxy may not notice that a client has left a stream until it next writes to it.

## What it logs

The framing check, the rate limits, the WAF, the geo rules and the jail write one line to standard error for each request they refuse. The honeypot writes one for each hit, a flagged network one for each window in which it reaches its threshold, the memory shed one whenever it starts or stops refusing requests, and the health checker one whenever a server leaves or rejoins the rotation. A backend that does not answer, or stops in the middle of a response or a WebSocket, is logged with its address and the reason, and so is a WebSocket that the proxy closes because it was idle:

```
[REQUEST] ip=203.0.113.9 refused: invalid content-length
[RATELIMIT] ip=203.0.113.9 refused: over the limit for "/login"
[WAF] ip=203.0.113.9 refused: score 10 rules=xss-1,xss-5 path="/search"
[HONEYPOT] ip=203.0.113.9 trap=/.env path="/.env" action=jail jailed=yes
[JAIL] ip=203.0.113.9 refused: jailed for honeypot:/.env
[GEO] flagged network AS1221 reached 500 requests in 60 s action=log
[SHED] live heap is 752214016 bytes, refusing requests
[HEALTH] 127.0.0.1:41080 left the rotation: status 503
[HEALTH] 127.0.0.1:41080 is back in rotation
[TUNNEL] 127.0.0.1:41080 closed: nothing sent for 3600 s
ERROR: 127.0.0.1:41080: ResponseTimeout
ERROR: 127.0.0.1:41080 broke off a response: ResponseTimeout
```

With `action: log` nothing happens to the address, and the geo rules let a flagged network through. `action: jail`, and `action: labyrinth` in the honeypot, also refuse the address for as long as `ddos.jail_cooldown_seconds` says, unless `honeypot.cooldown_seconds` or `geo.jail_cooldown_seconds` gives a time of its own. There is no jail without `ddos.jail_cooldown_seconds`, and the honeypot line then says `jailed=no`.

Whatever its action, the honeypot keeps the trap paths to itself. The visitor gets a `404` or the maze, and the backend never sees the request, so `action: log` is not a way to watch a path that your site needs. Some of the built-in traps are real paths on some sites, for example `/wp-login.php`, `/server-status` and everything under `/actuator/`. If yours serves one of them, set `honeypot.use_default_traps` to `false` and list your own traps in `extra_exact_paths` and `extra_prefix_paths`. The honeypot also answers `GET /robots.txt`, with a list of the traps, unless `serve_robots_txt` is `false`.

## What it refuses to do

These are deliberate, and they are why the rest of the output is worth trusting.

- **It will not fingerprint HTTP/2 in the Akamai format.** Warp does not surface the frame-level settings that format depends on. This is a documented architectural gap, not a backlog item.
- **It will not blend the Isolation Forest score into the GBDT score.** The 0.8/0.2 weighting everyone repeats is folk wisdom with no published basis. The forest is a gate on the ambiguous band or it is nothing.
- **It will not score with a model it cannot fully parse.** A multi-class ensemble, an unknown decision type, a malformed tree or a file that breaks off before its end is a `ParseError`, never silently degraded into a classifier that always says human.
- **It will not stand up a cleartext listener you did not ask for.** HTTPS redirect is a middleware you enable, not a port it opens.
- **It does not speak HTTP/3.** QUIC is out of scope here and this README will not imply otherwise.
- **It does not staple OCSP.** OCSP is on its way out: Let's Encrypt [switched its responders off](https://letsencrypt.org/2025/08/06/ocsp-service-has-reached-end-of-life) in August 2025, and Firefox now looks revocations up in a list of its own, CRLite.

## Commands

```sh
just setup         # dependencies and test certs
just install       # build, and put aenebris into ~/.local/bin
just run           # start on the default config
just backends      # the test upstreams for the three examples below
just https         # TLS listener
just sni           # multi-cert SNI
just lb            # one upstream for each balancing strategy
just ws-sse        # WebSocket + SSE demo, starts its own two servers
just ws-test       # a client for that demo, run it in a second terminal
just test          # the full HSpec suite
just ci            # build with warnings as errors + test
```

`just` with no argument lists every recipe grouped by area. While `just ws-sse` runs, `http://localhost:8081/` is a page that shows the events as they arrive.

## Learn

The `learn/` folder is the long version.

| Doc | What it covers |
|-----|----------------|
| [`learn/00-OVERVIEW.md`](learn/00-OVERVIEW.md) | What a reverse proxy is good for, a quick start, ten more minutes with it, and common problems with their solution |
| [`learn/01-CONCEPTS.md`](learn/01-CONCEPTS.md) | Request smuggling, TLS termination, streaming, WebSockets, load balancing, health checks and rate limits, each from zero, with real incidents and measurements |
| [`learn/02-ARCHITECTURE.md`](learn/02-ARCHITECTURE.md) | The order of the checks, the shared state, what each decision costs, and how the design fails, with diagrams |
| [`learn/03-IMPLEMENTATION.md`](learn/03-IMPLEMENTATION.md) | One request followed through the code, the mistakes that are easy to make there, and how the tests cover it |
| [`learn/04-CHALLENGES.md`](learn/04-CHALLENGES.md) | Twenty exercises, from a `Via` header field and a graceful stop to HTTP/3, eBPF/XDP and post-quantum TLS |

## Project Structure

```
haskell-reverse-proxy/
├── aenebris.cabal            # library / exe / test stanzas
├── stack.yaml                # GHC 9.10.3, Stackage LTS
├── app/Main.hs               # load config, validate, start
├── src/Aenebris/
│   ├── Proxy.hs              # listeners, middleware order, routing
│   ├── Upstream.hs           # forwards a request or an upgrade, relays the response
│   ├── Tunnel.hs             # relays a WebSocket both ways, with an idle limit
│   ├── Config.hs             # YAML schema, parse + validate
│   ├── Config/Section.hs     # a parser that refuses keys it does not read
│   ├── Backend.hs            # STM backend pool
│   ├── LoadBalancer.hs       # the three balancing strategies
│   ├── HealthCheck.hs        # active probes, eject and readmit
│   ├── TLS.hs                # TLS 1.2/1.3, SNI credentials
│   ├── Connection.hs         # time limits, telling streams and upgrades apart
│   ├── Middleware/           # framing check, security headers, HTTPS redirect
│   ├── RateLimit.hs          # token bucket
│   ├── DDoS/                 # EarlyData, MemoryShed, IPJail, ConnLimit
│   ├── Fingerprint/JA4H.hs   # request fingerprint
│   ├── WAF/                  # Rule, Patterns, Engine
│   ├── Honeypot.hs           # trap paths, jail and labyrinth
│   ├── Geo.hs                # GeoIP rules + ASN request counts
│   ├── Net/                  # client addresses, Host header
│   └── ML/
│       ├── Features.hs       # 28 features of a request
│       ├── Model.hs          # LightGBM-shaped ADT, trees as struct-of-arrays
│       ├── Loader.hs         # v4 text-format parser
│       ├── Inference.hs      # tree walk + sigmoid
│       ├── Calibration.hs    # Platt + isotonic
│       ├── IForest.hs        # Liu 2008 anomaly scorer
│       ├── Engine.hs         # the decision pipeline
│       └── Middleware.hs     # the WAI integration
├── test/
│   ├── Spec.hs               # the modules on their own
│   ├── ProxySpec.hs          # the whole proxy against local backends
│   ├── TunnelSpec.hs         # WebSockets through the whole proxy
│   ├── CommandSpec.hs        # the built program: its log and its exit code
│   ├── Harness.hs            # recording backend, raw HTTP/1.1 and HTTP/2 clients
│   └── fixtures/             # GeoIP databases, LightGBM models and their scores
├── scripts/                  # writes the LightGBM fixtures
├── examples/                 # configs, test backends, cert generation
└── learn/                    # the teaching track
```

## Requirements

Linux, with GHC 9.10.3 and Stack (both from [ghcup](https://www.haskell.org/ghcup/)), [`just`](https://github.com/casey/just), the development headers of zlib and GMP (`zlib1g-dev` and `libgmp-dev` on Debian and Ubuntu), `openssl` for the test certificates and the test suite, and Python 3 for the test backends. The WebSocket demo also needs [`uv`](https://docs.astral.sh/uv/), which fetches the two Python packages it uses. A GeoIP database is optional and only needed for the geo rules.

## Roadmap

Planned, and not built yet:

- An installer that takes a fresh machine to `aenebris` on the `PATH` in one command
- The bot detector in the request path: a config key that loads a model, and a way to fit the Isolation Forest
- RFC 9421 HTTP Message Signatures and Web Bot Auth, so that a signed crawler is let through before any scoring
- Structured logs: a JSON access log through `fast-logger`, events through `katip`
- A Prometheus endpoint with request, health, rate limit and WAF counters
- OpenTelemetry spans for the handshake, the WAF, the backend connection and the response
- Hot reload of the config and the WAF rules through `hinotify`, validated before the swap
- An admin API on a Unix domain socket, authenticated by `SO_PEERCRED`
- ACME certificate issuance and renewal over HTTP-01 and DNS-01, ARI-aware per RFC 9773
- Zero-copy WebSocket relaying through `splice`
- Time limits per upstream
- Benchmarks of the request path, the tunnel and the bot detector

## License

[AGPL 3.0](LICENSE).
