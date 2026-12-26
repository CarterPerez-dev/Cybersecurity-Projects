<!-- ©AngelaMos | 2026 -->
<!-- 02-ARCHITECTURE.md -->

# Aenebris: Architecture

[01-CONCEPTS.md](./01-CONCEPTS.md) explained what a proxy has to do. This chapter shows how the parts are arranged, why they stand in this order, what each decision costs, and how the whole thing fails.

## The whole picture

Aenebris is one process. There is no database, no queue and no helper program.

```
 clients
    │
    v
┌──────────────────────────────────────────────────────────────────┐
│ listeners      :8080 plain        :8443 TLS                      │
│                one light thread for each connection              │
│                        │                                         │
│                        v                                         │
│ stages         headers > framing > redirect > rate limit >       │
│                memory > jail > network > honeypot >              │
│                early data > firewall                             │
│                        │                                         │
│                        v                                         │
│ choice         route > limit of the route > balancer             │
│                        │                                         │
│                        v                                         │
│ forwarding     request out, answer back, piece by piece ─────────┼──> servers
│                                                                  │
│ memory         server states, buckets, jail, counters            │
│                        ^                                         │
│ background     health checks, sweepers, heap watcher ────────────┼──> servers
└──────────────────────────────────────────────────────────────────┘
```

Warp, a Haskell library, is the HTTP server. It accepts connections, reads HTTP/1.1 and HTTP/2, and hands over each request as a value. `http-client` is used in the other direction, towards the servers. Everything between the two is this project.

## Stages like the layers of an onion

Warp expects an `Application`: a function that takes a request and a second function, `respond`, to answer with. A `Middleware` takes one application and returns another. That is the entire plug-in system. A stage either calls `respond` itself, which ends the matter, or it calls the application inside it.

`listenerApp` in `Proxy.hs` builds the onion from the inside out:

```haskell
      wafApp           = wafMiddleware psWafRuleSet (proxyApp state)

      earlyDataApp     = if ddosEarlyDataReject ddosCfg
                           then earlyDataGuard wafApp
                           else wafApp
...
      limitedApp = case psRateLimiter of
        Just rl -> rateLimitMiddleware rl shedApp
        Nothing -> shedApp
...
  in maybe id addSecurityHeaders
       (securityConfigFor (configSecurityHeaders psConfig))
       (framingGuard redirectedApp)
```

This is the first Haskell of the lessons, so here is how to read it. `case psRateLimiter of` asks whether the file wants a rate limit. `Just rl` means yes, and the limiter `rl` is wrapped around `shedApp`, the layer built before it. `Nothing` means no, and `shedApp` is passed on as it is. `maybe id addSecurityHeaders` makes the same choice for the security headers in one line. [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md#reading-the-haskell) begins with tables of all these symbols.

Read the snippet from the bottom to the top, and you have the order in which a request meets the stages:

| | Stage | Module | Refuses with | Runs |
|---|---|---|---|---|
| 1 | connection limit | `DDoS/ConnLimit.hs` | a closed connection | with `ddos.per_ip_connections` |
| 2 | framing check | `Middleware/Framing.hs` | `400`, `501` | always |
| 3 | HTTPS redirect | `Middleware/Redirect.hs` | `301` | with `redirect_https`, on a plain listener |
| 4 | rate limit | `RateLimit.hs` | `429` | with `rate_limit` at the top level |
| 5 | memory shedding | `DDoS/MemoryShed.hs` | `503` | with `ddos.memory_shed_bytes` |
| 6 | jail | `DDoS/IPJail.hs` | `403` | with `ddos.jail_cooldown_seconds` |
| 7 | network rules | `Geo.hs` | `403` | with `geo.enabled` |
| 8 | honeypot | `Honeypot.hs` | `404` or a maze | with a `honeypot` section |
| 9 | early data | `DDoS/EarlyData.hs` | `425` | unless switched off |
| 10 | firewall | `WAF/Engine.hs` | `403` | always |
| 11 | route | `Proxy.hs` | `404` | always |
| 12 | limit of the route | `RateLimit.hs` | `429` | with `rate_limit` on a path |
| 13 | balancer | `LoadBalancer.hs` | `503` | always |
| 14 | forwarding | `Upstream.hs` | `502`, `504` | always |

A stage that the file does not ask for is not in the onion at all. It costs nothing.

**Why this order?** Three reasons decide it.

- **Read before you judge.** Every later stage looks at header fields and paths. So the first stage makes sure that they mean the same to everyone.
- **Cheap before expensive.** Looking up one address in a map takes next to no time. Comparing a request with 22 patterns is far more work, and a jailed visitor never gets that far.
- **Outermost covers everything.** The security headers wrap the rest, so a `403` from the firewall carries them like any page.

The first line of the table is special. Warp asks about the connection limit when a connection is ready, which is after the TLS handshake. The limit saves sockets and memory. It does not save the work of the handshake.

## The way of one request

```
 client                    proxy                              server
    │    TLS handshake       │                                   │
    ├───────────────────────>│ certificate for the name          │
    │    GET /hello, HTTP/2  │                                   │
    ├───────────────────────>│ stages 2 to 12                    │
    │                        │ pick a server, count it as busy   │
    │                        │      GET /hello, HTTP/1.1         │
    │                        ├──────────────────────────────────>│
    │                        │      200 and the first piece      │
    │    200 and the piece   │<──────────────────────────────────┤
    │<───────────────────────┤                                   │
    │    next piece          │      next piece                   │
    │<───────────────────────┤<──────────────────────────────────┤
    │    end                 │      end                          │
    │<───────────────────────┤<──────────────────────────────────┤
    │                        │ count it as free again            │
```

Nothing is collected on the way. The proxy hands a piece to the client before it reads the next one, so a slow client slows the server down, and no memory fills up in between.

## Threads

Each listener has a thread, each connection has one, and with HTTP/2 each request has one too. That would be reckless with threads of the operating system. The threads of the Haskell runtime are far lighter. The runtime spreads thousands of them over a few real ones, and when one waits for the network, another runs. The code can therefore be written as if waiting were free: read, then write, then read again.

Some more threads work in the background:

- one **health checker** for each upstream with a `health_check`. It asks all its servers at the same time and then sleeps for the interval
- **sweepers** that forget old entries: rate limits and the jail every 30 seconds, networks every 60
- a **heap watcher**, once a second, if memory shedding is on

## What is remembered

| What | Where | Written by | Read by | Kept small by |
|---|---|---|---|---|
| state and open requests of each server | `RuntimeBackend` | health checker, every request | balancer | the file |
| buckets | map: address, [path class](./01-CONCEPTS.md#how-much-is-too-much) | every limited request | the same | 64 classes per address, sweeper |
| jail | map: address, end of the sentence | honeypot, network rules | jail stage | expiry, sweeper |
| open connections | map: address, number | Warp's open and close hooks | the same | the connections themselves |
| requests per network | map: network, window | network stage | the same | 200,000 entries, sweeper |
| "refuse new requests" | one flag | heap watcher | shedding stage | |

Many threads read and write these at the same moment. The usual protection is a lock around each value, and it is easy to forget one. Here the values live in a `TVar`, and every access runs inside `atomically`. Such a block takes effect as a whole or not at all. If another thread changed something that the block had read, the runtime throws its work away and runs it again. This is **software transactional memory**, STM for short.

It matters in the balancer. Weighted round robin reads all scores, picks the highest and updates several of them. Two requests that did this half and half would ruin the pattern. As one transaction, they cannot.

## One server's life

```haskell
data BackendState
  = Healthy
  | Unhealthy
  | Recovering
  deriving (Eq, Show)
```

`data` lists the three values that a state can have, and `deriving` lets the compiler write the code that compares and prints them. A server starts as `Healthy`, so the proxy can serve from its first second. The concepts chapter has the diagram that leads from one state to the next. Only `Healthy` servers get requests. An upstream without a `health_check` has no checker, and its servers stay `Healthy` forever.

## The file is a contract

A proxy with a misspelled limit is a proxy without a limit, and nobody notices until the limit is needed. So the file is read strictly, in three steps, and each can stop the start:

1. **Shape** (`loadConfig`). Unknown keys, keys that stand twice, and values of the wrong kind. `10s` becomes a number of seconds here, so no later code has to deal with `banana`.
2. **Sense** (`validateConfig`). Routes that lead to an upstream that does not exist, two entries for one host, a rate that cannot be read.
3. **Reality** (when the listeners start). Ports that are taken, certificates that are missing, and keys that do not fit.

Most errors name the place and, where that helps, the choices. The one about a port that is taken does not: it leaves out the port.

## Decisions and their price

**Refuse, do not repair.** RFC 9112 allows a proxy to clean up some doubtful requests and send them on. Aenebris answers `400`, and over HTTP/1.1 it hangs up as well. *The price:* a sloppy client that gets away with it elsewhere fails here. *The gain:* the server is spared the requests that two programs could read differently.

**Always stream.** *The price:* once the first piece is out, an error can only break the transfer. Nothing can look at a whole body either, so the firewall does not see uploads. *The gain:* memory that does not depend on the size of a file, and live streams that work without a special case.

**Limit the pauses, not the transfer.** *The price:* a client that takes one piece every 25 seconds may keep a connection for a very long time. Only a limit on connections helps against that. *The gain:* large downloads and slow lines survive.

**Two sets of connections to the servers.** Requests that may be repeated share a pool. All others open a connection. *The price:* one more round trip for each upload. *The gain:* the proxy never runs an order twice, and no upload arrives empty.

**All state in one process.** *The price:* a restart forgets every bucket and every sentence in the jail. Two proxies side by side do not know of each other, so `100/minute` becomes 200. All buckets of a limit also hang on a single `TVar`, and requests that change it at the same moment have to start over. *The gain:* nothing to install, nothing to wait for, and no second system that can fail.

**Haskell from the socket to the rule.** TLS, HTTP and the patterns come from Haskell libraries. Under them lies some C: the ciphers, hashes and elliptic curves, the arithmetic with large numbers (GMP), the parser for the YAML file (libyaml), and zlib, which `http-client` brings along. *The price:* you get what those libraries can do. This version of the TLS library signs only with RSA, P-256, Ed25519 and Ed448 keys, and it has no key exchange that would resist a quantum computer. *The gain:* one language to read, and a compiler that refuses a `case` that forgets a possibility. The project turns that warning into an error, so a new kind of verdict cannot fall through to "allow".

**The file is read once.** *The price:* a change needs a restart, and a restart cuts requests that are under way. *The gain:* the settings never change under a running request.

## How it fails

| What happens | What the visitor gets | What the log says |
|---|---|---|
| a server refuses the connection | `502` | `ERROR: 127.0.0.1:8000: ConnectionFailure ...` |
| a server says nothing for 30 seconds, and the visitor uses HTTP/1.1 | `504` | `ERROR: 127.0.0.1:8000: ResponseTimeout` |
| the same, and the visitor uses HTTP/2 | a connection that ends without an answer | usually nothing |
| a server dies in the middle of an answer | a transfer that breaks off | `ERROR: 127.0.0.1:8000 broke off a response: ...` |
| all servers of an upstream fail their checks | `503` | `ERROR: No healthy backends available` |
| the heap passes 70 percent of its budget | `503` with `Retry-After: 1` | `[SHED] live heap is ... bytes, refusing requests` |
| the proxy is stopped | a connection that ends without an answer | nothing |

Three of these deserve a second look.

**The silent server.** Browsers and `curl` speak HTTP/2 to a TLS listener, so most visitors belong in the second of its two rows. Two clocks run at the same time, and both are set to 30 seconds. One gives the server its time. The other belongs to Warp, and it ends an HTTP/2 connection on which no byte has moved. Warp's clock started a few milliseconds earlier, so the connection is gone before the `504` can go out. `curl` reports `(16) Error in the HTTP2 framing layer`. Of 80 such requests, none got an answer, and only 15 left a line in the log.

The `504` gets through if other requests keep the same connection busy, or if Warp's clock is the longer one. `slowloris_seconds: 35` in the `ddos` section of the file is enough for that.

**The dead server.** Another one may be alive, and Aenebris does not try it. Until the third failed check, a part of the visitors gets errors.

**No server at all.** When *every* check fails, the proxy trusts the checks more than the servers.

### What it does not protect against

Know these before you rely on the proxy. Each is a door that the design leaves open, and several are exercises in [04-CHALLENGES.md](./04-CHALLENGES.md).

- **The visitor's address ends here.** Servers see the proxy as their client. A field such as `X-Forwarded-For` arrives as the client wrote it, so it may be a lie.
- **Behind another proxy, the limits count that proxy.** Rate limit, jail and connection limit use the address of the TCP connection.
- **Paths are compared as they are written.** `/%6cogin` is not `/login` to the proxy, and it is to most servers. And `/login` as a route also covers `/loginhelp`, because a route is a prefix.
- **The connection limit leaks.** Warp runs the close hook for refused connections too, and the hook gives back a slot that was never taken. With a limit of 2, five of eight connections were open at the same time. Treat the number as a brake.
- **The header limit is for HTTP/1.1 only.** Warp does not apply `ddos.max_header_bytes` to HTTP/2. There the library has a fixed limit, 64 KB for all fields of a request together, and the file cannot lower it.
- **The firewall reads the path and the query.** Bodies and other fields go through unread.
- **Servers in several upstreams are counted several times.** Each upstream has its own list, its own checks and its own count of open requests.
- **Nothing limits the queue in front of a slow server.** Every request waits with a thread and a connection of its own, for up to 30 seconds.
- **The stretch to the servers is plain HTTP.**

## Where to add something

**A new check** is a function of type `Middleware` in a module of its own. Put it into `listenerApp` at the place where its cost and its needs belong. If it needs a setting, add the field and its key in `Config.hs`. Then extend the test "adds them to the answers that the proxy gives itself" in `ProxySpec.hs`, which walks through the refusals of the stages.

**A new way to balance** starts with a constructor in `LoadBalancerStrategy`. The compiler then lists every place that has to know about it.

**A new field for the servers** goes into `upstreamHeaders` in `Upstream.hs`, behind the call that strips the client's fields.

Next, [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md) follows one request through all of this.
