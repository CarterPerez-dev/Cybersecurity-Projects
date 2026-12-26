<!-- ©AngelaMos | 2026 -->
<!-- 00-OVERVIEW.md -->

# Aenebris: Overview

## What This Is

Aenebris is a reverse proxy written in Haskell. It stands between the internet and your web servers. It ends the TLS connection, picks the server that should answer, and passes the answer back piece by piece. On the way it refuses requests that are malformed, too many, or hostile. It is one program with one YAML file, and it keeps everything it needs to remember in memory.

These lessons are about that job: how a proxy reads HTTP, forwards it without changing its meaning, shares work among servers, notices when one is gone, and limits what a single visitor can cost you. The project also contains a firewall and a honeypot, which are extra checks on the same path, and a bot detector, which is a library so far. The lessons say what they are for and where they sit.

## Why This Matters

Everything your application receives has passed through the proxy first. That makes the proxy the best place to enforce a rule, and the worst place for a mistake. Three real cases:

- **Kubernetes, 2018.** The API server also works as a proxy. When a server behind it refused to switch protocols, the API server left the connection open anyway. Whoever had asked could then send requests straight to that server, and they carried the API server's own credentials. The flaw is CVE-2018-1002105, rated 9.8.
- **HTTP/2 Rapid Reset, 2023.** A client opens a request and takes it back at once, thousands of times in a row. That is nearly free for the client and costs the server real work. Google saw 398 million requests per second, Cloudflare 201 million (CVE-2023-44487).
- **Dell, 2024.** A partner portal answered questions about orders without a limit. The person who put the result up for sale said that he had sent 5,000 requests a minute for three weeks and collected 49 million customer records.

One is a mistake in forwarding, one is a protocol used against its server, and one is a missing limit. All three belong to the job of a proxy. You will read the code for the first and the third. The HTTP/2 library under this project deals with the second, and [01-CONCEPTS.md](./01-CONCEPTS.md) shows what it does. The sources are at the end of that chapter.

**What it is good for:**

- **One door for several services.** Three small applications on one machine share one public port and one place for certificates, and each keeps its own host name.
- **Taking a server out quietly.** Let its health page answer `503` and wait for the log line. From then on, new requests go to the other servers. Downloads and WebSockets that are already open stay on this one, so give them time to finish. Then stop it.
- **A lab for HTTP.** Put it between `curl` and a tiny server, and look at what arrives. The lessons do this a lot.

It has no access log, no metrics, and no way to reload its file without a restart. The [Roadmap](../README.md#roadmap) lists what is missing. Read it, run it and take it apart before you think about putting it in front of something you care about.

## What You'll Learn

**Security ideas:**

- **Request smuggling.** Why two programs that disagree about where a request ends can be played against each other.
- **Fields for one hop.** Why a proxy has to throw some header fields away, and how the order of two steps decides whether a client can remove your own.
- **Replay and repetition.** When it is safe to send a request a second time, and when it runs an order twice.
- **Limits that hold.** Token buckets, time limits on pauses, and what an attacker does to a limit that counts the wrong thing.

**Technical skills:**

- **Streaming.** Passing on a 400 MB file with less than 100 MB of memory, and making a broken transfer look broken.
- **Sharing state between thousands of threads** with software transactional memory instead of locks.
- **Load balancing and health checks**, including the case where the cleverest strategy sends almost everyone to a dead server.
- **Testing a network program from the outside**, with a backend that records what it receives.

**Tools:** Warp (the HTTP server library), WAI (its interface for applications), `http-client`, `tls`, STM, Hspec, `curl`, and `openssl s_client`.

## Prerequisites

**You should know:**

- **What an HTTP request looks like.** A line such as `GET /page HTTP/1.1`, then header fields, then perhaps a body. If you have used `curl -v`, you know enough.
- **What a port and a TCP connection are.**
- **How to use three terminals at once.** One runs a test server, one runs the proxy, and one asks questions.

You do not have to know Haskell. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md#reading-the-haskell) begins with tables of the symbols that the snippets use.

**You need:**

- **Linux**, with [`just`](https://github.com/casey/just) to run the recipes
- **GHC 9.10.3 and Stack**, both from [ghcup](https://www.haskell.org/ghcup/)
- **The development headers of zlib and GMP.** On Debian and Ubuntu the packages are `zlib1g-dev` and `libgmp-dev`
- **`openssl`**, for the test certificates and the test suite
- **Python 3**, for the test servers
- **[`uv`](https://docs.astral.sh/uv/)**, only for the WebSocket demo

Plan for about 6 GB of disk space. The compiler takes 2.8 GB, and the libraries with Stack's package index another 2.6 GB.

## Quick Start

In the first terminal:

```bash
git clone https://github.com/CarterPerez-dev/Cybersecurity-Projects.git
cd Cybersecurity-Projects/PROJECTS/advanced/haskell-reverse-proxy
just setup      # builds the dependencies and makes test certificates
just backend    # a test server on port 8000, leave it running
```

The first `just setup` compiles every library, which takes a while. Later runs take seconds.

In a second terminal, in the same folder:

```bash
just run        # builds the proxy and starts it on port 8081
```

When it is ready, it says:

```
Loading configuration from: examples/config.yaml
Configuration loaded and validated successfully
Starting Aenebris reverse proxy
Loaded 1 upstream(s)
Loaded 1 route(s)
Health checking enabled for 0 upstream(s)
HTTP/2 enabled
WAF enabled (Phase 1: paranoia level 2, default rule pack)
* HTTP server listening on :8081
```

Three of these words come back all the time. An **upstream** is a named group of servers that do the same job. A **route** says which upstream answers for a host name and a path. This file has one of each. **WAF** is short for web application firewall, and you will see it at work in a moment.

In a third terminal:

```bash
curl http://localhost:8081/
```

```
{
  "message": "Hello from test backend!",
  "path": "/",
  "method": "GET"
}
```

The answer was written by the test server on port 8000. You asked port 8081. That is a reverse proxy.

The file that arranged this is short. Here is `examples/config.yaml`, with `...` in the place of its comments:

```yaml
version: 1
...
listen:
  - port: 8081
...
upstreams:
  - name: test-backend
    servers:
      - host: "127.0.0.1:8000"
        weight: 1
...
routes:
  - host: "localhost"
    paths:
      - path: /
        upstream: test-backend
```

`listen` names the ports where visitors arrive. The upstream is called `test-backend` and has one member, the test server. The `weight` matters only for an upstream with several members. The route sends every path under the name `localhost` to that upstream. The other files in `examples/` add certificates, more servers and health checks.

The proxy listens on every network interface of your machine. While it runs, others in your network can reach port 8081 too.

## Ten More Minutes

**See a refusal.** With the same two programs running, ask for something that looks like an attack:

```bash
curl 'http://localhost:8081/search?q=<script>'
```

```
403 Forbidden - request blocked by Aenebris WAF
```

The firewall compares the path and the query of each request with patterns of known attacks, and `<script>` fits one of them. The second terminal tells you more than the visitor learns:

```
[WAF] ip=127.0.0.1 refused: score 5 rules=xss-1 path="/search"
```

**Turn on TLS.** Stop the proxy with Ctrl-C and run `just https` in its place. Then:

```bash
curl -k https://localhost:8443/hello
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' http://localhost:8080/hello
just tls13
```

The first command gets the same kind of answer as before, now encrypted. The other two print:

```
301 https://localhost:8443/hello
```
```
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
Protocol: TLSv1.3
```

**Lose a server.** Stop both programs. Run `just backends` in the first terminal, which starts three test servers in the background, and `just lb` in the second. Then, in the third:

```bash
for i in 1 2 3 4 5 6 7; do curl -s http://localhost:8081/weighted | grep '"port"'; done
```

```
  "port": 8000,
  "port": 8000,
  "port": 8002,
  "port": 8000,
  "port": 8001,
  "port": 8000,
  "port": 8000,
```

Port 8000 has weight 5 and the others have weight 1, and that is what you see. Now stop the server on port 8001 and ask the path that takes turns:

```bash
pkill -f 'test_backend_multi.py 8001'
for i in 1 2 3 4 5 6; do curl -s -o /dev/null -w '%{http_code} ' http://localhost:8081/; done; echo
```

```
200 502 200 200 502 200
```

Wait half a minute and run the loop again. The proxy has noticed, and every answer is `200`:

```
[HEALTH] 127.0.0.1:8001 left the rotation: ConnectionFailure Network.Socket.connect: <socket: 124>: does not exist (Connection refused)
```

The line appears three times, because the example puts the same servers into three upstreams, one for each way of balancing, and checks each upstream. `just kill-backends` stops the other servers.

**Watch a stream.** Stop `just lb` and run `just ws-sse` in its place. It starts two small servers and the proxy. In the third terminal:

```bash
curl -N http://localhost:8081/events
```

One event arrives every second, as the server sends it. Stop it with Ctrl-C. `just ws-test` checks a WebSocket and the stream at the same time and prints `[PASS]` for both.

## Project Structure

```
haskell-reverse-proxy/
├── app/Main.hs              # reads the file, checks it, starts the proxy
├── src/Aenebris/
│   ├── Proxy.hs             # listeners, the order of the checks, routing
│   ├── Upstream.hs          # forwards a request and relays the answer
│   ├── Tunnel.hs            # relays a WebSocket in both directions
│   ├── Backend.hs           # what is known about each server
│   ├── LoadBalancer.hs      # three ways to pick a server
│   ├── HealthCheck.hs       # asks each server whether it is well
│   ├── TLS.hs               # certificates, versions, ciphers
│   ├── RateLimit.hs         # token buckets
│   ├── Config.hs, Config/   # the YAML file
│   ├── Middleware/          # framing check, security headers, redirect
│   ├── DDoS/                # early data, memory, connections, jail
│   ├── WAF/ Honeypot.hs Geo.hs Fingerprint/
│   └── ML/                  # the bot detector, a library for now
├── test/                    # the suite and its recording backend
└── examples/                # configurations and test servers
```

Two files carry most of the ideas. `Proxy.hs` decides what happens in which order, and `Upstream.hs` is the forwarding itself. Read those two first.

## Next Steps

1. [01-CONCEPTS.md](./01-CONCEPTS.md) explains the ideas from zero, with real incidents and measurements.
2. [02-ARCHITECTURE.md](./02-ARCHITECTURE.md) shows the parts, what the design costs, and how it fails.
3. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) follows one request through the code.
4. [04-CHALLENGES.md](./04-CHALLENGES.md) has twenty exercises, from an evening to a few weeks.

## Common Issues

**The proxy answers, but not with your page**
```
Not Found: No route configured for this host/path
```
The name in the address has to match a `host` in the file. The example knows `localhost`, so `http://127.0.0.1:8081/` gets this answer. Use the name, or add a route for the address.

**The server behind the proxy does not answer**
```
Bad Gateway: No valid response from the backend server
```
The log names the server and the reason:
```
ERROR: 127.0.0.1:8000: ConnectionFailure Network.Socket.connect: <socket: 123>: does not exist (Connection refused)
```
Start the server, or correct its `host` in the file. If the server is running, ask it directly with `curl --noproxy '*' http://localhost:8000/`. When that works, look at your environment: with `http_proxy` or `HTTP_PROXY` set, Aenebris sends its own requests through that proxy. The option `--noproxy` keeps `curl` from doing the same. `env -u http_proxy -u HTTP_PROXY just run` starts Aenebris without the two variables.

**Every request gets a `503`**
```
Service Unavailable: No healthy backends available
```
All servers have failed their health check. The `[HEALTH]` lines say why. `status 404` means that the servers are fine and the `path` under `health_check` is wrong.

**The port is taken**
```
aenebris: Network.Socket.bind: resource busy (Address already in use)
```
`just stop` ends a proxy that is still running. If another program owns the port, copy the example, change `port`, and pass the copy: `just run my-config.yaml`. The line `* HTTP server listening on :8081` above the error means nothing here, because it is printed before the port is opened.

**No certificate**
```
ERROR: Failed to load TLS certificate
  CertFileNotFound "examples/certs/localhost.crt"
```
`just gen-certs` makes the test certificates.

**A key that does not exist**
```
ERROR: Failed to load configuration
Error in $.ddos: Unknown key 'per_ip_conections' (expected one of: early_data_reject, per_ip_connections, memory_shed_bytes, memory_shed_high_water, max_header_bytes, slowloris_seconds, jail_cooldown_seconds)
```
Correct the spelling. The proxy refuses to start with a key it does not know, because a misspelled limit would otherwise be no limit at all.

**`just setup` stops at `zlib`**
```
Missing dependency on a foreign library:
* Missing (or bad) C library: z
```
Install the zlib headers, `zlib1g-dev` on Debian and Ubuntu.

**A page loads, but its scripts do not run.** The browser console says:
```
Executing inline script violates the following Content Security Policy directive 'script-src 'self''.
```
Aenebris adds a content security policy to pages that have none, and the default one forbids scripts inside the page. Let the application send its own policy, which is left alone, or choose `security_headers: testing` while you work on it.

## Related Projects

- [ja3-ja4-tls-fingerprinting](../../../intermediate/ja3-ja4-tls-fingerprinting) looks at the TLS handshake that this proxy ends, and recognizes clients by it.
- [api-rate-limiter](../../api-rate-limiter) puts the limits inside the application, where they can count users instead of addresses.
- [honeypot-network](../../honeypot-network) turns the idea behind this proxy's trap paths into six fake services.
- [chaos-engineering-tool](../../../intermediate/chaos-engineering-tool) breaks parts of a system on purpose and checks whether its controls still hold.
