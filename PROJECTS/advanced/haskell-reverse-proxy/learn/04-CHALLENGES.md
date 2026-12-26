<!-- ©AngelaMos | 2026 -->
<!-- 04-CHALLENGES.md -->

# Aenebris: Challenges

Every exercise says what to build, where in the code to start, and how you know that it works. They are ordered by effort. Many also name a trap, and leave the solution to you. Paths are under `src/Aenebris`.

Three habits help with all of them:

- **Write the test first.** `test/ProxySpec.hs` tests the whole proxy against a server that records what it receives. Copy the test that is closest to your idea.
- **Watch the wire.** The Python listener in [03-IMPLEMENTATION.md](./03-IMPLEMENTATION.md#the-run) shows what really arrives.
- **Run `just ci` at the end.** It treats warnings as errors.

## Easy: an evening each

### 1. Leave a trace with `Via`

RFC 9110 section 7.6.3 says that a gateway must add a `Via` field to every request it passes on. Aenebris does not. The field helps to find loops and tells the server which HTTP version the client used.

- **Start** in `upstreamHeaders` in `Upstream.hs`.
- **It works** when the listener shows `Via: 1.1 aenebris` for `curl --http1.1` and a different version for HTTP/2. A `Via` that the client sent has to stay, with yours after it. A client that sends `Connection: Via` must not be able to remove yours.

### 2. Choose the address to listen on

Every listener accepts connections on all network interfaces. Add an optional `host` next to `port`, so that `host: "127.0.0.1"` keeps a listener private.

- **Start** with `ListenConfig` in `Config.hs`, then `launchServer` in `Proxy.hs`. Warp has `setHost`.
- **It works** when `ss -ltn` shows `127.0.0.1:8081` and no longer `0.0.0.0:8081`. The test "reads every key of every section into its own field" has to know the new key.

### 3. Take no detours

With `http_proxy` set, Aenebris sends its requests to the servers through that proxy. The variable is meant for programs that go out to the internet. A reverse proxy knows its servers and should go straight to them.

- **Start** in `upstreamManagerSettings` in `Upstream.hs`. `http-client` has `managerSetProxy` and `noProxy`.
- **It works** when `http_proxy=http://127.0.0.1:9 just run` still answers with `200`. The environment belongs to a whole process, so the test fits into `CommandSpec.hs`.

### 4. Renew the security headers

Mozilla's documentation marks two fields of the default set as deprecated, [`X-XSS-Protection`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/X-XSS-Protection) and [`Expect-CT`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Expect-CT). One that is missing is [`Cross-Origin-Opener-Policy`](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Opener-Policy), which stops other sites from keeping a handle on a window with your page.

- **Start** with the three configurations in `Middleware/Security.hs`.
- **It works** when `just tls-headers` shows the new set and a server that sends its own `Cross-Origin-Opener-Policy` keeps it.
- **The trap:** the value `same-origin` breaks logins and payments that open a pop-up window. Decide which of the sets can afford it.

## Intermediate: a weekend each

### 5. Say when the connection limit refuses somebody

The rate limit, the firewall and the jail write a line when they refuse a request. The limit on connections only hangs up. The visitor does not know why, and neither do you, so you cannot tell an attack from a limit that is too low.

- **Start** with `connLimitOnOpen` in `DDoS/ConnLimit.hs`. It knows the answer before Warp does.
- **It works** when an address that is refused a hundred times within a minute leaves one line, and the line says how often. A second address gets a line of its own.
- **The trap:** one line per refused connection lets an attacker fill your disk, and a table of everybody who was ever refused fills your memory. The sweeper in `DDoS/IPJail.hs` shows how to forget old entries.

### 6. Try the next server

A `GET` that meets a dead server gets a `502`, although a living server stands next to it. Let the proxy try another one.

- **Start** in `upstreamApp` in `Proxy.hs`. `managerFor` in `Upstream.hs` already knows which requests may be repeated.
- **It works** when the experiment at the end of this page answers all 300 requests with `200`, whatever the strategy.
- **The trap:** all requests share one turn counter, so a second attempt can land on the same dead server. A version that simply asked the balancer again still lost 3 of 300 requests. And once a single byte has gone to the client, it is too late to try anything.

### 7. Stop without cutting anyone off

A `SIGTERM` ends the process at once, and requests that are under way get no answer. Every restart hits somebody.

- **Start** in `launchServer` in `Proxy.hs`. Warp has `setInstallShutdownHandler` and `setGracefulShutdownTimeout`.
- **It works** when a request that needs three seconds still gets its `200` after `kill -TERM`, a new connection is refused right away, and the program then ends by itself.
- **The trap:** `startProxy` waits with `waitAnyCancel`. As soon as the first listener has finished, that function cancels all others.

### 8. Say who the visitor is

Servers behind the proxy do not learn the visitor's address, and a forged `X-Forwarded-For` reaches them untouched. Send the real address, and remove what the client claimed. Then add a list `trusted_proxies`. If the connection comes from one of them, believe its header field, and use that address for the limits and the jail as well.

- **Start** with `upstreamHeaders` in `Upstream.hs` and `clientIPKey` in `RateLimit.hs`. A stage at the very outside that replaces `remoteHost` saves you from touching most limits. The connection limit is the exception. Warp asks for it when a connection opens, before there is a request with a header field, so it keeps counting the trusted proxy. Decide what `per_ip_connections` should do there.
- **It works** when three things hold. A forged field from a stranger changes nothing. Two visitors behind a trusted proxy have separate buckets. The listener shows the right address in both cases.
- **The trap:** the field is a list, and everyone on the way appends to its end. The first entry is whatever the client wrote. Read it from the right and stop at the first address that you do not trust.

### 9. Write an access log

The proxy logs refusals and errors, and says nothing about the rest. Add one line per request with the time, the address, the method, the path, the status, the bytes and the duration.

- **Start** with a new `Middleware` on the outside of `listenerApp`.
- **It works** when a transfer that broke off (03 shows how to make one) looks different from a complete one. The status is `200` in both cases.
- **The trap:** never print a path as it is. Quotes and control characters in it could forge parts of your log. The existing messages use `show`, which escapes them. Requests that Warp refuses by itself never reach your stage. `reportingRefusals` in `Middleware/Framing.hs` shows where they pass.

### 10. Resume TLS sessions

Every connection pays for a full handshake. TLS lets a returning client skip most of it.

- **Start** in `hardened` in `TLS.hs`. `warp-tls` has a setting `tlsSessionManagerConfig`.
- **It works** when this prints `New` once and then `Reused` five times. Today it prints `New` six times.

```bash
openssl s_client -connect localhost:8443 -tls1_2 -reconnect < /dev/null 2>&1 | grep -E '^(New|Reused)'
```

- **The trap:** leave `tlsEarlyDataSize` at zero. With more, the listener would accept early data itself, and nothing would mark those requests for the `425` check.

### 11. Do not empty the pool

One wrong `path` under `health_check` makes every server look dead, and the proxy answers `503` for a site that is fine. Envoy ignores the checks when fewer than half of the servers are left. Build something similar, with a share that the file can set.

- **Start** in `selectBackend` in `LoadBalancer.hs`.
- **It works** when a health path that returns `404` everywhere no longer stops the site, and a line in the log says that the checks are being ignored.
- **The question behind it:** when is `503` the better answer?

## Hard: a week or more

### 12. Learn from real requests

Three failed checks take up to half a minute. The requests themselves know much earlier that a server is gone. Take a server out when real requests fail, and let one through now and then to see whether it is back.

- **Start** at `refuse` and `breakOff` in `Upstream.hs`, where failures are known, and `recordFailure` in `Backend.hs`.
- **It works** when `least_connections` in the experiment below loses a handful of requests and no longer 262.
- **The trap:** decide what a failure is. A refused connection is one. A `404` is not. What about a `500`, or a `504` on a page that is always slow?

### 13. Read a path once and for all

`/login`, `/%6cogin` and `/./login` are one page for most servers and three paths for the proxy. Routes, path limits and traps should see one normal form.

- **Start** with `selectRoute` and `pathMatches` in `Proxy.hs`, and `matchTrap` in `Honeypot.hs`. RFC 3986 section 6.2.2 describes the normal form.
- **It works** when the three spellings share one bucket, and the test "relays the target the client wrote" still passes.
- **The trap:** decode only what is safe to decode. `%2F` is not a slash that separates segments, and `%25` must never turn into a `%` that starts a new code.

### 14. Let the firewall read bodies

`WAF/Rule.hs` knows a `PhaseRequestBody`, and no rule uses it. Check the first part of a body before the request goes on.

- **Start** with `evaluatePhase1` and `wafMiddleware` in `WAF/Engine.hs`. WAI has `setRequestBodyChunks` to hand on what you have already read.
- **It works** when `curl -d 'text=<script>' http://localhost:8081/comment` gets a `403`, and an upload of 400 MB still arrives whole without filling the memory.
- **The trap:** a pattern can lie across the border between two pieces, and an attacker can put 100 KB of nothing in front of it. Where do you stop reading, and what do you do with the rest?

### 15. Put the bot detector to work

The whole chain exists and is tested, and no key in the file loads a model.

- **Start** with `mlBotDetectionMiddleware` in `ML/Middleware.hs`, and give it a place in `listenerApp`. `scripts/regen_lgbm_fixture.py` shows how to train a small model.
- **It works** when a model with a single split on `ua_bot_keyword` stops `curl` and lets a browser pass, and a model file that is cut in half stops the start with the reason.
- **The trap:** the loader checks a file against itself. That the model expects the same 28 numbers in the same order is for you to check.

### 16. Reload the file while running

Every change of the file needs a restart. On a signal, read the file again, check it, and swap the settings.

- **Start** with `initProxyState` in `Proxy.hs`. The firewall rules already sit in a `TVar`, ready to be replaced.
- **It works** when a loop of `curl` sees no failed request while the file changes, and a broken file changes nothing and leaves one line in the log.
- **The trap:** servers that stay in the file should keep their health and their open requests. Old health checkers have to end.

### 17. Encrypt the last stretch

Allow `https://` servers, and check their certificates.

- **Start** with `upstreamRequest` and `newUpstreamManagers` in `Upstream.hs`. The package `http-client-tls` provides the settings.
- **It works** when a server with a certificate for another name gives a `502` with a clear line in the log, and there is never a silent fall back to HTTP.
- **The trap:** WebSockets do not use the managers. `openUpgrade` opens its own socket.

## Expert: open ended

### 18. A key exchange for the time after quantum computers

Somebody who records traffic today can read it on the day that a large enough quantum computer exists. The answer is a key exchange that combines X25519 with ML-KEM. [Cloudflare reports](https://blog.cloudflare.com/pq-2025/) that recent versions of all major browsers and of OpenSSL have it switched on. This proxy does not have it:

```bash
openssl s_client -connect localhost:8443 -tls1_3 -groups X25519MLKEM768 < /dev/null 2>&1 | grep alert
```

```
... ssl/tls alert handshake failure ... SSL alert number 40
```

- **Start** in `stack.yaml` and `TLS.hs`. The Haskell library `tls` has ML-KEM since version 2.4, says its [changelog](https://github.com/haskell-tls/hs-tls/blob/main/tls/CHANGELOG.md), and this project uses 2.1.8. `warp-tls` also contains a fixed list of the groups it offers.
- **It works** when the command above completes a handshake and a client that only knows X25519 still gets one.

### 19. HTTP/3

The project leaves HTTP/3 out on purpose. As an exercise it is a good one, because `warp-quic` runs the same `Application` over QUIC.

- **Start** in `launchServer`. The current [`warp-quic`](https://hackage.haskell.org/package/warp-quic) needs Warp 3.5, and `stack.yaml` pins Warp 3.4 and says why: `pauseTimeout` does nothing in 3.5. So the first task is to replace the clocks.
- **It works** when a client with HTTP/3 gets the same page, and every check on the path still fires.
- **The trap:** which stages assume TCP? The connection limit does. What does the fingerprint write for the version?

### 20. Jail in the kernel

A jailed address still costs a TCP connection, a TLS handshake and a thread, only to read `403`. On Linux, an XDP program can drop its packets before the network stack sees them.

- **Start** with `jail` and `purgeExpired` in `DDoS/IPJail.hs`, which know when a sentence begins and ends. [linux-ebpf-security-tracer](../../../beginner/linux-ebpf-security-tracer) is a gentle way into eBPF.
- **It works** when a packet capture on the client's machine shows its connection attempts and no answer, and the address gets through again after its time. On the proxy's machine `tcpdump` shows nothing, because XDP [drops a packet before `tcpdump` can see it](https://docs.ebpf.io/linux/program-type/BPF_PROG_TYPE_XDP/). There, use [`xdpdump`](https://github.com/xdp-project/xdp-tools/blob/main/xdp-dump/README.org) or a counter in your own program.
- **The trap:** the proxy may be stopped while an address is in jail. Who ends the sentence then?

## The experiment

Exercises 6 and 12 need a dead server among slow ones. This makes two servers that take 0.2 seconds per answer. Port 8001 stays empty.

```bash
cat > /tmp/slow.py <<'EOF'
import http.server, sys, time
class Slow(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(0.2)
        self.send_response(200)
        self.send_header("Content-Length", "3")
        self.end_headers()
        self.wfile.write(b"ok\n")
    def log_message(self, *args):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Slow).serve_forever()
EOF
cat > /tmp/sink.yaml <<'EOF'
version: 1
listen: [{port: 8081}]
upstreams:
  - name: app
    strategy: least_connections
    servers:
      - {host: "127.0.0.1:8000", weight: 1}
      - {host: "127.0.0.1:8001", weight: 1}
      - {host: "127.0.0.1:8002", weight: 1}
routes: [{host: localhost, paths: [{path: /, upstream: app}]}]
EOF
python3 /tmp/slow.py 8000 & python3 /tmp/slow.py 8002 &
```

Run `just run /tmp/sink.yaml` in a second terminal, and then, in the first, 300 requests with 20 at a time:

```bash
seq 300 | xargs -P 20 -I{} curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8081/ | sort | uniq -c
```

```
     38 200
    262 502
```

`kill %1 %2` ends the two servers.

## When you are stuck

Make the problem smaller until one `curl` command shows it, and compare what the client got with what the server received. Then read the test that comes closest. The names of the tests are sentences, and `just test-list` prints all of them.
