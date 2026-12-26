<!-- ©AngelaMos | 2026 -->
<!-- 01-CONCEPTS.md -->

# Aenebris: Concepts

This chapter explains the ideas behind the proxy, one at a time and from zero. Most come with a real incident or a measurement, and each ends with the file where you will meet it again. The measurements come from this project, run on one machine with small test servers.

## One door for many servers

```
                         ┌── HTTP ──>  server A
 visitor ── TLS ──> proxy ── HTTP ──>  server B
                         └── HTTP ──>  server C
```

A forward proxy works for the people behind it: an office sends all its traffic through one. A reverse proxy works for the servers behind it. Visitors think that it is the server. It holds the public address and the certificate, and it is the one place where a rule covers every service at once.

Something gets lost on the way. Server A sees a connection from the proxy, so the visitor's own address is gone. The usual repair is a header field that carries it, `X-Forwarded-For` or the standardized `Forwarded`. RFC 7239 warns that the field "cannot be relied upon to be correct", because everyone on the way can write into it, the visitor included.

Aenebris adds neither field, and it passes on whatever the client wrote there. A server behind it must not believe either one. [04-CHALLENGES.md](./04-CHALLENGES.md) has the exercise that changes this.

## Where does a request end?

On an HTTP/1.1 connection, requests follow each other as a plain run of bytes. Nothing marks the border between them, so the reader has to count. There are two ways to announce the length of a body. `Content-Length: 45` gives a number. `Transfer-Encoding: chunked` sends pieces with a length each, and a piece of length zero is the end.

What if a request uses both?

```
POST / HTTP/1.1
Host: localhost
Content-Length: 45
Transfer-Encoding: chunked

0

GET /admin HTTP/1.1
Host: localhost

```

A program that believes `Content-Length` sees one request with a body of 45 bytes. A program that believes `Transfer-Encoding` sees an empty `POST`, and then a second request for `/admin`. If the proxy is the first kind and the server is the second kind, the proxy has just delivered a request that it never saw. It checked no route, no limit and no firewall rule for it. This is **request smuggling** (RFC 9112 section 11.2, CWE-444).

Both kinds exist. Send these bytes straight to the project's test server (with the command below and port 8000), and it answers like this:

```
  "method": "POST",
  "body_length": 45,
  "body_received": "0\r\n\r\nGET /admin HTTP/1.1\r\nHost: localhost\r\n\r\n"
```

It counted to 45 and took the second request for text. The standard gives `Transfer-Encoding` priority, so a server that follows it would have run that request.

HTTP/2 looks safe at first. It cuts a request into frames, and every frame carries its own length. But the servers behind a proxy usually speak HTTP/1.1, so the proxy translates. The length of a field value is counted too, so the encoding can carry a value with a line break in it. The standard forbids such a value (RFC 9113 section 8.2.1), but an attacker can send it anyway. Written out as HTTP/1.1, the line break ends the line, and what follows becomes a new field or a new request. RFC 9113 section 10.3 therefore demands that a translator checks every field first.

**A real case.** In April 2025, Cloudflare learned of a hole in Pingora, its proxy framework (CVE-2025-4366). When Pingora answered from its cache, it did not read the body of the request. The unread bytes stayed in the connection and were taken for the start of the next request. An attacker could change the header fields and the URL of that request on its way to the customer's server. Cloudflare closed the hole within 22 hours and found no sign that anyone had used it. Pingora is written in Rust. A language that prevents memory errors does not make two programs count alike, and that goes for Haskell too.

**The defense:**

1. Refuse everything that could be read in two ways. RFC 9112 section 6.3 asks for a `400`.
2. On HTTP/1.1, close the connection afterwards. The bytes that follow may belong to the refused request.
3. Never copy the client's length. Count the body and write a length of your own.
4. Before a translation from HTTP/2, check the method, the path and every field for what HTTP/1.1 would misread.

With `just backend` and `just run` from the overview, you can send the example yourself:

```bash
bash -c 'exec 3<>/dev/tcp/localhost/8081
printf "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 45\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: localhost\r\n\r\n" >&3
cat <&3'
```

```
HTTP/1.0 400 Bad Request
...
Connection: close
...
400 Bad Request: ambiguous body length
```

There is one answer, and the connection is gone. The test server saw nothing.

**The same disagreement about paths.** `/login` and `/%6cogin` name the same page, since `%6c` is the letter `l` (RFC 3986 section 2.3). Aenebris compares paths as it receives them and does not decode them. To it these are two paths, and to most servers they are one. A limit on `/login` does not cover the second spelling. In February 2025, attackers got past the login of the management page of Palo Alto firewalls, because the nginx in front and the Apache behind it understood the same path differently (CVE-2025-0108). Use routes to pick a server. Let the application decide who may see a page.

*In the code: `Middleware/Framing.hs`, and `upstreamBody` and `escapeTarget` in `Upstream.hs`.*

## Fields for one hop

Most header fields describe the message. A few describe only the connection it is traveling on, such as `Keep-Alive`, `Transfer-Encoding` and `Upgrade`. They are meant for the next program and end there. RFC 9110 section 7.6.1 calls them hop-by-hop fields, and lets the sender add to the list: every name in the `Connection` field must be removed before the message goes on.

That gives the client a pair of scissors. Suppose that a proxy adds the visitor's address and then applies the list. A client that sends `Connection: X-Forwarded-For` cuts the address out again. Apache's proxy module did this up to version 2.4.53 (CVE-2022-31813), and the advisory says that it could be used to get past checks on the address.

The cure is the order of two steps. Remove first, then add. While `just https` is running, this request asks Aenebris to drop two fields, one of which is the proxy's own:

```bash
curl -k --http1.1 https://localhost:8443/ -H 'Connection: X-JA4H, X-Session' -H 'X-Session: 42'
```

The server behind it receives:

```
GET / HTTP/1.1
Host: localhost:8443
User-Agent: curl/8.14.1
Accept: */*
x-ja4h: ge11nn050000_10181fdede18_000000000000_000000000000
```

`X-Session` is gone, as requested. `x-ja4h` is there, because it was added last. To watch this yourself, put the few lines of Python from [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md#the-run) in the place of the test server.

*In the code: `endToEnd` and `upstreamHeaders` in `Upstream.hs`.*

## Ending TLS at the door

TLS promises three things. Nobody on the way can read the data, nobody can change it, and the server is who it claims to be. The third promise rests on a certificate, a signed statement that a public key belongs to a name. During the handshake the server proves that it holds the matching private key.

A certificate with the wrong key is useless, because every handshake fails. That is easy to get wrong when files are renewed, and easy to find out early: derive the public key from the private one and compare. Aenebris does this before it opens the port.

**Terminating** TLS means that the encryption ends at the proxy. It has to, because the path and the header fields are inside. The price is that the last stretch is plain HTTP. The proxy and its servers belong on one machine, or in a network that only you control.

**Versions and ciphers.** RFC 8996 retired TLS 1.0 and 1.1 in March 2021. For TLS 1.2, RFC 9325 recommends only suites with a fresh key for every connection (ECDHE) and with encryption that also detects changes (AEAD). A fresh key has a pleasant effect: whoever records your traffic today and steals your private key next year still cannot read the recording. Aenebris offers TLS 1.2 and 1.3 with nine suites, and all of them have both properties.

**One address, many names.** A browser says in its first message which name it wants, so the server can pick the certificate (SNI, RFC 6066 section 3). Later, inside the encrypted connection, the `Host` field names the site again. These are two separate decisions, as the SNI example of this project shows:

| Name in the handshake | `Host` field | Certificate shown | Answered by |
|---|---|---|---|
| `api.localhost` | `api.localhost` | `api.localhost` | server on 8001 |
| `web.localhost` | `web.localhost` | `web.localhost` | server on 8002 |
| `api.localhost` | `web.localhost` | `api.localhost` | server on 8002 |
| `other.localhost` | `other.localhost` | `default.localhost` | the proxy, `404` |

**The first visit.** Many visits begin with plain `http://`. A redirect to HTTPS helps only if nobody in the same network answers first. The field `Strict-Transport-Security` (HSTS) closes that gap for later visits: the browser remembers to use HTTPS from the start. RFC 6797 section 7.2 forbids sending it over plain HTTP, where anyone could have written it.

**Early data.** TLS 1.3 lets a returning client put its first request into its first message, which saves a round trip. Whoever records that message can send it again. For a `GET` that is harmless. For `POST /order` it is a second order. RFC 8470 has the answer: a terminator marks such a request with `Early-Data: 1`, and a server that cannot risk a repeat says `425 Too Early`. The TLS listeners of Aenebris accept no early data, so its check is for the case that another terminator stands in front of it.

*In the code: `TLS.hs`, `Middleware/Redirect.hs`, `Middleware/Security.hs`, `DDoS/EarlyData.hs`.*

## Passing on without holding on

A proxy can collect the whole answer and then send it, which is called buffering. Or it can send every piece as it arrives, which is streaming. Buffering costs memory for each visitor at the same time, and a live stream of events would never reach anyone, because it has no end.

Aenebris always streams. One download through it raised its peak memory like this:

| Size of the file | Peak memory before | Peak memory after |
|---|---|---|
| 50 MB | 14 MB | 45 MB |
| 400 MB | 14 MB | 43 MB |

The peak differs from run to run. In nine more downloads it was between 36 and 93 MB, and it did not follow the size of the file.

**The price** is that the status goes out first. If the server dies in the middle, the proxy has already said `200 OK` and cannot take it back. All it can do is make the break visible. Over HTTP/1.1 it leaves out the final chunk and hangs up. An HTTP/2 connection carries many requests at once, each in a **stream** of its own, so there it resets that one stream. `curl` then reports one of these:

```
curl: (18) transfer closed with outstanding read data remaining
curl: (92) HTTP/2 stream 1 was not closed cleanly: INTERNAL_ERROR (err 2)
```

A proxy that ends such an answer politely has turned half a file into a complete one.

**How long is too long?** A limit on the whole transfer hits the wrong people: large files on slow lines, and every live stream. No limit at all invites Slowloris, an attack that opens many connections and sends each request a few bytes at a time, so that the server keeps waiting (CVE-2007-6750). The way out is to limit the pauses and leave the total open:

```
 request ──> first byte ──> piece ──> piece ──> piece ──> end
        30 s           30 s      30 s      30 s      30 s
```

Each wait has its own clock, and every piece that arrives starts a new one. An answer that does not announce its length may be a live stream, so over HTTP/1.1 its pauses may last an hour.

An HTTP/2 connection has one more clock. When no byte has moved for 35 seconds, the connection ends, whatever it was waiting for. (`slowloris_seconds` in the file changes the number.) A live stream with longer pauses therefore has to send a comment line (`:`) now and then. The 35 seconds are five more than a server gets for its first byte. Otherwise the connection would be gone before the proxy could send an error.

On the other side, a trickle from a client must not count as progress. With `slowloris_seconds: 3`, a client that sent one header line per second was disconnected after three seconds.

*In the code: `relayResponse` in `Upstream.hs`, `defaultTimeoutConfig` in `Connection.hs`.*

## When a request becomes a pipe

A WebSocket starts as an HTTP request with `Upgrade: websocket`. If the server agrees, it answers `101 Switching Protocols`. From then on the connection carries messages in both directions that are no longer HTTP. The proxy turns into a pipe. It copies bytes and understands nothing.

The dangerous moment is the answer. RFC 6455 section 1.3 says: "Any status code other than 101 indicates that the WebSocket handshake has not completed and that the semantics of HTTP still apply." A proxy that opens the pipe without looking hands the client a direct line to the server.

**This is what happened in Kubernetes.** The API server passed upgrade requests on to other servers. When one of them refused, the connection stayed open, and the client could write further requests into it. They reached the server behind with the TLS credentials of the API server itself (CVE-2018-1002105, rated 9.8).

The defense is one comparison. Only a `101` opens the pipe. Every other answer is relayed like a normal response, and the client's next bytes are a new request that goes through every check.

*In the code: `forwardUpgrade` and `tunnel` in `Upstream.hs`, `Tunnel.hs`.*

## Sending twice

Opening a connection takes time, so a proxy keeps connections to its servers open and uses them again. A server closes a connection that has been idle for a while. Sometimes it does so in the very moment in which the proxy sends the next request. The proxy sees an error and cannot tell whether the request arrived.

A `GET` can simply be sent again. A `POST /order` cannot, because it may already have run. RFC 9110 section 9.2.2 calls a method idempotent if repeating it changes nothing further, and it forbids a proxy to retry any other method on its own. There is a second reason: a body that is streamed is gone after the first attempt, and the repeated request would arrive empty.

Aenebris splits requests in two. `GET`, `HEAD` and `OPTIONS` without a body share the pool of open connections and are repeated if needed. Everything else gets a connection of its own, which cannot have been closed for being idle. The price is one extra TCP connect per upload.

*In the code: `managerFor` in `Upstream.hs`.*

## Sharing the work

**Round robin** goes through the servers in turn. That is fair if all servers and all requests are alike.

**Weighted round robin** gives a stronger server more turns. The naive way with weights 5, 1 and 1 is A A A A A B C, which hits A with five requests in a row. The smooth way, which nginx describes in the commit that introduced it, spreads them. Each server has a running score. Every turn adds its weight to the score, the highest score wins, and the winner pays the sum of all weights:

| Turn | A (5) | B (1) | C (1) | Winner pays 7 |
|---|---|---|---|---|
| 1 | 5 | 1 | 1 | A |
| 2 | 3 | 2 | 2 | A |
| 3 | 1 | 3 | 3 | C |
| 4 | 6 | 4 | -3 | A |
| 5 | 4 | 5 | -2 | B |
| 6 | 9 | -1 | -1 | A |
| 7 | 7 | 0 | 0 | A |

After seven turns every score is zero again. This is the order that you saw in the overview: 8000, 8000, 8002, 8000, 8001, 8000, 8000.

**Least connections** picks the server with the fewest open requests. A slow server collects open requests and is therefore spared. It sounds like the smartest choice, and it has a trap. Put three servers behind the proxy without a health check. Two need 0.2 seconds per answer, and the third is switched off. Now send 300 requests, 20 at a time:

| Strategy | `200` | `502` |
|---|---|---|
| `round_robin` | 200 | 100 |
| `least_connections` | 39 | 261 |

The dead server refuses every connection at once. It never has an open request, so it always looks like the least busy one, and it swallows almost everybody. Google's book on site reliability says that such a server is "sinkholing traffic". What saves you is to find out quickly that it is dead.

*In the code: `LoadBalancer.hs`, `trackConnection` in `Backend.hs`.*

## Is it still alive?

A **health check** asks each server a small question at a fixed interval, usually `GET /health`. Aenebris counts only a `200` within two seconds as a good answer.

One bad answer proves little, because networks hiccup. One good answer after a crash proves little too. So a change needs several answers in a row, three bad ones to leave and two good ones to return:

```
              3rd failure in a row
  Healthy ──────────────────────────> Unhealthy <────┐
     ^                                    │          │
     │                         1 success  │          │ 1 failure
     │     2nd success in a row           v          │
     └─────────────────────────────── Recovering ────┘
```

The price is time. With an interval of ten seconds, the third failed check comes 20 to 30 seconds after a crash. Until then, every request that lands on the dead server is a `502`.

**A health check can also do harm.** On October 20, 2025, new servers in Amazon's us-east-1 region were put into service before their network was ready. The health checks of the network load balancers failed, although the load balancers and the servers behind them were fine. Results alternated between good and bad, healthy capacity was taken out and put back, and the extra work slowed the checks down further. Engineers ended it at 9:36 AM by switching off the automatic failover. Amazon announced a limit on how much capacity one load balancer may lose in this way.

**What if every server fails?** There are two schools. Aenebris answers `503` for all. Amazon's application load balancer does the opposite: if every server of a group is unhealthy, it sends requests to all of them and hopes. Envoy, by default, ignores the health status as soon as fewer than half of the servers are available. The strict answer is easier to understand. It also means that one wrong `path` in the file takes a whole site down.

*In the code: `HealthCheck.hs`, `recordFailure` and `recordSuccess` in `Backend.hs`.*

## How much is too much?

A **token bucket** is the usual way to limit a rate. The bucket holds a number of tokens. A request takes one, and new ones drip in at a steady pace. If the bucket is empty, the request is refused. Two numbers describe it: the size, which is how many requests may come at once, and the pace, which is the average over time.

`rate_limit: 3/minute` means a bucket of three that gets a new token every 20 seconds. Five quick requests, then a sixth to see the header fields:

```
200 200 200 429 429
```
```
HTTP/1.1 429 Too Many Requests
...
X-RateLimit-Limit: 3
X-RateLimit-Remaining: 0
X-RateLimit-Reset: 20
Retry-After: 20
```

`429` and the advice to send `Retry-After` come from RFC 6585 section 4.

**Whose bucket?** Aenebris keeps one for each client address and each **path class**, which is a group of paths that are counted together. For a limit on one path in the file, the class is everything that this entry answers: `/login`, for example, and all that begins with it. For the limit at the top of the file, it is every path with the same first part. `/api/users` and `/api/orders` share a bucket, and `/images/logo` has another.

Counting by address has limits of its own. A company or a mobile network can put many people behind one address. An attacker can own many addresses. And if a content network stands in front of Aenebris, all visitors arrive from its addresses and share a bucket.

**The missing limit.** The person who copied 49 million records from Dell in 2024 had registered as a partner and then guessed the seven characters of a service tag, 5,000 times a minute. The site reportedly had no rate limit at all.

**The limiter is a target too.** Every new bucket needs memory, and a client can invent paths without end. Here a client gets buckets for at most 64 classes, and everything beyond them shares one more. A sweeper throws away buckets that are full again, because a full bucket and no bucket mean the same.

*In the code: `RateLimit.hs`.*

## Protecting the proxy itself

**Rapid Reset** (CVE-2023-44487) needs nothing but valid HTTP/2. A client opens a stream with a request and resets it at once. Servers limit how many streams may be open at the same time, but a stream that was reset does not count. So the limit never bites, while the server has already begun to work. Google's advice is to close the whole connection. The library under Aenebris does that:

| Opened and reset at once | What the server does |
|---|---|
| 4 streams | keeps the connection |
| 5 streams | closes it: `GOAWAY`, "too many rst_stream" |

`RST_STREAM` is the frame that resets a stream. `GOAWAY` is the frame with which one side ends the whole connection and says why.

Other limits are optional and stand in the configuration file. **Connections per address** caps what one client can hold open. **Memory shedding** answers new requests with `503` while the heap is above a share of its budget, so that some visitors are turned away and the program does not fall over for everyone. The **jail** refuses an address for a while after it did something no visitor does.

*In the code: the limit on resets is part of the [`http2`](https://hackage.haskell.org/package/http2-5.4.14/docs/Network-HTTP2-Server.html) library, where it is called `rstRateLimit`. The optional limits are in `DDoS/`, and `listenerSettings` in `Proxy.hs`.*

## The extra checks

These parts look at what a request wants. They sit late on the path, after the cheap checks, and just before the request would reach a server.

**The web application firewall** (WAF) compares the path and the query with patterns of known attacks. One match is weak evidence, so matches add up: 5 points for a critical rule, 4 for an error, 3 for a warning, 2 for a notice. At 5 points the request is refused. This is the anomaly scoring of the OWASP Core Rule Set, with the same numbers. A paranoia level from 1 to 4 decides how many rules take part. A higher level catches more, and it accuses more innocent visitors. Aenebris runs 25 rules from levels 1 and 2.

It is wrong sometimes. A customer who searches your shop for `select a gift from the list` gets a `403`, because `select ... from` is how SQL begins. And it sees no bodies. A firewall like this buys you time to repair the application.

Its patterns can hurt the proxy as well. On July 2, 2019, one new firewall rule used up the processors of Cloudflare's whole network, and its customers' sites failed for 27 minutes. The regular expression tried combination after combination by backtracking. The library used here, `regex-tdfa`, needs time in proportion to the length of the text, whatever the pattern.

**The honeypot** waits for requests that no visitor of yours would make, such as `/.env`. In 2024, Unit 42 described a group that had asked for this file on 110,000 domains and used the cloud keys inside for extortion. The proxy answers such a request itself, writes a line, and can put the address into the jail. It also lists the traps in `robots.txt`, so that polite crawlers stay away. RFC 9309 section 3 reminds you that this file protects nothing and makes every path in it public.

**Network rules** refuse countries, or react when a network that you flagged sends too much. They need a database that maps addresses to places, and they are a coarse tool.

**The fingerprint** (JA4H) is a short summary of how a client writes its requests: the method, the version, and the number and order of the header fields. `curl` with a copied browser name still writes like `curl`. Aenebris computes it for each request and gives it to the server in `X-JA4H`.

**The bot detector** turns a request into 28 numbers and asks a trained model. For now it is a library with tests, and the running proxy does not use it. The code is careful about one thing for a good reason. On November 18, 2025, a file for Cloudflare's bot detection doubled in size and passed a built-in limit of 200 features. The proxy treated that as impossible and crashed, and sites behind it failed for hours. The loader here returns an error for every file that it does not fully understand, and it has limits of its own.

*In the code: `WAF/`, `Honeypot.hs`, `Geo.hs`, `Fingerprint/JA4H.hs`, `ML/`.*

## How the ideas fit together

```
 bytes ──> one clear request ──> allowed? ──> a living server ──> the whole answer
             TLS                   limits       balancing            streaming
             framing               jail         health checks        limits on pauses
             one-hop fields        firewall     safe repetition      visible breaks
```

Each step relies on the one before it. A limit per path is worthless if a second request can hide in the first one. Balancing is worthless if the balancer does not know who is alive.

## Standards

| Catalog | Entry | Where it shows up here |
|---|---|---|
| CWE | [CWE-444](https://cwe.mitre.org/data/definitions/444.html), inconsistent interpretation of HTTP requests | framing check |
| CWE | [CWE-113](https://cwe.mitre.org/data/definitions/113.html), line breaks in header fields | checks before HTTP/2 becomes HTTP/1.1 |
| CWE | [CWE-770](https://cwe.mitre.org/data/definitions/770.html), resources without limits | every limit in this chapter |
| CWE | [CWE-1333](https://cwe.mitre.org/data/definitions/1333.html), expensive regular expressions | choice of the pattern library |
| OWASP Top 10:2025 | [A02](https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/) Security Misconfiguration | strict configuration, security headers |
| OWASP Top 10:2025 | [A05](https://owasp.org/Top10/2025/A05_2025-Injection/) Injection | firewall rules |
| OWASP API Security 2023 | [API4](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/) Unrestricted Resource Consumption | rate limits |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | firewall, framing check |
| MITRE ATT&CK | [T1499](https://attack.mitre.org/techniques/T1499/) Endpoint Denial of Service | limits, shedding, time limits |
| MITRE ATT&CK | [T1595.003](https://attack.mitre.org/techniques/T1595/003/) Wordlist Scanning | honeypot |

## Testing your understanding

1. A proxy believes `Content-Length`, and the server behind it believes `Transfer-Encoding`. Which of the two writes `/admin` into its log?
2. Why is it not enough to answer `400` to an ambiguous request and keep the connection?
3. The limit is `10/second`. How many requests can a client get through in the first second? In the first minute?
4. A server behind `least_connections` starts to answer every request with a `500` after one millisecond. What happens to it, and which setting ends it?
5. Your site is behind a content network, and you set `rate_limit: 100/minute`. Who is limited?
6. A download breaks off after 80 percent. The proxy has already sent `200 OK`. How does the browser find out?
7. Somebody renames `/health` to `/status` on all your servers. What do visitors see half a minute later, and what would they see behind Amazon's load balancer?
8. Why does a cap on open streams not stop Rapid Reset?

## Further Reading

**Standards**
- [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html), HTTP semantics: 7.6.1 for one-hop fields, 9.2.2 for repeating requests
- [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html), HTTP/1.1: 6.3 for the length of a message, 11.2 for smuggling
- [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html), HTTP/2: 6.4 and 6.8 for resetting a stream and ending a connection, 8.2.1 and 10.3 for translating to HTTP/1.1
- [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html) and [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325.html), which TLS versions and suites to use
- [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066.html) for SNI, [RFC 6797](https://www.rfc-editor.org/rfc/rfc6797.html) for HSTS, [RFC 8470](https://www.rfc-editor.org/rfc/rfc8470.html) for early data
- [RFC 6455](https://www.rfc-editor.org/rfc/rfc6455.html) for WebSockets, [RFC 6585](https://www.rfc-editor.org/rfc/rfc6585.html) for `429`, [RFC 7239](https://www.rfc-editor.org/rfc/rfc7239.html) for `Forwarded`, [RFC 9309](https://www.rfc-editor.org/rfc/rfc9309.html) for `robots.txt`, [RFC 3986](https://www.rfc-editor.org/rfc/rfc3986.html) for the spelling of paths

**The incidents**
- [Pingora and request smuggling](https://blog.cloudflare.com/resolving-a-request-smuggling-vulnerability-in-pingora/), Cloudflare, 2025, and [Pingora itself](https://github.com/cloudflare/pingora)
- [CVE-2018-1002105](https://github.com/kubernetes/kubernetes/issues/71411), the Kubernetes issue
- [CVE-2022-31813](https://httpd.apache.org/security/vulnerabilities_24.html) in Apache's list, and [how it was found](https://www.synacktiv.com/en/publications/cve-2022-31813-forwarding-addresses-is-hard) by Synacktiv
- [CVE-2025-0108](https://www.bleepingcomputer.com/news/security/hackers-exploit-authentication-bypass-in-palo-alto-networks-pan-os/), the path that two programs read differently
- Rapid Reset, explained by [Google](https://cloud.google.com/blog/products/identity-security/how-it-works-the-novel-http2-rapid-reset-ddos-attack) and by [Cloudflare](https://blog.cloudflare.com/technical-breakdown-http2-rapid-reset-ddos-attack/)
- [Slowloris](https://security-tracker.debian.org/tracker/CVE-2007-6750) in Debian's security tracker
- [The disruption in us-east-1](https://aws.amazon.com/message/101925/), Amazon's own summary of October 2025
- The copied Dell records, in [BleepingComputer](https://www.bleepingcomputer.com/news/security/dell-api-abused-to-steal-49-million-customer-records-in-data-breach/) and [TechCrunch](https://techcrunch.com/2024/05/10/threat-actor-scraped-49m-dell-customer-addresses-before-the-company-found-out/)
- Cloudflare's outages of [July 2, 2019](https://blog.cloudflare.com/details-of-the-cloudflare-outage-on-july-2-2019/) and [November 18, 2025](https://blog.cloudflare.com/18-november-2025-outage/)
- [The hunt for `.env` files](https://unit42.paloaltonetworks.com/large-scale-cloud-extortion-operation/), Unit 42, 2024

**Going deeper**
- [Load Balancing in the Datacenter](https://sre.google/sre-book/load-balancing-datacenter/), the chapter with the sinkhole
- [Smooth weighted round robin](https://github.com/nginx/nginx/commit/52327e0627f49dbda1e8db695e63a4b0af4448b1), the nginx commit with its own table
- What to do when everyone is unhealthy: [Amazon](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/target-group-health-checks.html) and [Envoy](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/upstream/load_balancing/panic_threshold)
- [Anomaly scoring](https://coreruleset.org/docs/2-how-crs-works/2-1-anomaly_scoring/) and [paranoia levels](https://coreruleset.org/docs/2-how-crs-works/2-2-paranoia_levels/) of the OWASP Core Rule Set
- [Regular expressions in Haskell](https://wiki.haskell.org/Regular_expressions), on engines that backtrack and engines that do not
- [JA4+](https://github.com/FoxIO-LLC/ja4), the family of fingerprints
- [Server-sent events](https://html.spec.whatwg.org/multipage/server-sent-events.html), the format of the live streams
- [Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy), with a section on several policies at once
- [Warp](https://aosabook.org/en/posa/warp.html), the design of the server library, told by its authors
- [Composable memory transactions](https://www.microsoft.com/en-us/research/publication/composable-memory-transactions/), the paper behind STM
