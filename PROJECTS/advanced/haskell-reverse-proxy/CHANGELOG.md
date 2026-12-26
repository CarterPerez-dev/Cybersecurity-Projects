# Changelog for `aenebris`

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to the
[Haskell Package Versioning Policy](https://pvp.haskell.org/).

## Unreleased

### Added

- A framing check in front of every other stage. A request whose method, target,
  host, header fields or length could mean something else to another HTTP/1.1
  server gets a `400`, and its connection is closed. `chunked` is the only
  `Transfer-Encoding` that passes; another one gets a `501`.
- `rate_limit` on a route path.
- `strategy` on an upstream: `round_robin`, `weighted_round_robin` or
  `least_connections`. An open WebSocket counts as a connection.
- `security_headers`: `default`, `strict`, `testing` or `off`.
- `redirect_port` beside `redirect_https`, for a public HTTPS port that differs
  from the one in the config.
- One log line on standard error for each request that the framing check, a rate
  limit, the WAF, the geo rules or the jail refuses, and for each honeypot hit,
  flagged network, server that leaves or rejoins the rotation and WebSocket that
  is closed for being idle.

### Changed

- Responses are relayed piece by piece, as the backend sent them. The limits are
  on pauses, not on the whole transfer; the README lists them.
- Only `GET`, `HEAD` and `OPTIONS` requests without a body share backend
  connections.
- A WebSocket stays open for an hour without traffic. A refused upgrade is
  relayed with its body, and a backend may be given as an IPv6 address or as a
  name with several addresses.
- The proxy answers `Expect: 100-continue` itself, and relays response headers
  with fields of up to 60,000 bytes and with several hundred of them. Over HTTP/2
  a response has one `Date`.
- Warp 3.4.22 and http2 5.4.14 replace the versions of the Stackage snapshot. A
  chunked upload with an invalid size, or one that the client breaks off, no longer
  counts as a complete body, and the size of HTTP/2 request headers is limited
  (CVE-2026-49975).
- `redirect_https` sends visitors to the port of the TLS listener.
- A security header is added only when the backend has not sent it, and
  `Strict-Transport-Security` and `Expect-CT` only over TLS. The answers that the
  proxy gives itself carry the headers too, from the redirect to the honeypot.
- Routes match the `Host` header in any case, and on any port unless they name
  one. SNI names match in any case too.
- Health checks decide which servers get traffic. Only upstreams with a
  `health_check` are probed, as often as its `interval` says, and a redirect counts
  as a failure.
- The JA4H fingerprint goes to the backend in the `X-JA4H` request header, not to
  the client, and is correct for HTTP/2.
- The `ddos` limits apply to TLS listeners as well. `per_ip_connections` is exact:
  the end of a refused connection no longer frees a slot.
- A quiet connection is closed after 35 seconds instead of 30, so that the `504`
  for a silent backend gets out over HTTP/2 too. HTTP/2 is off when
  `ddos.slowloris_seconds` is 30 or less.
- An address stays in the jail for `ddos.jail_cooldown_seconds` unless the
  honeypot or the geo rules have a time of their own.
- Startup stops on a key that the proxy does not know or that stands twice in one
  section, on a second entry for the same host, path or SNI domain, on a
  `rate_limit`, an `interval` or an `action` that is not valid, on
  `ddos.memory_shed_bytes` without heap statistics, and on a TLS key that does not
  belong to its certificate or is not RSA, ECDSA on P-256, Ed25519 or Ed448.
- Every line reaches a redirected log at once.
- `just ws-sse` starts the two servers of its demo together with the proxy, on ports
  48203 and 48204, and serves the demo page at the root.
- The model loader refuses a file that breaks off early, a tree count that differs
  from the header, a tree with a loop or a shared node, and an undefined decision
  type. It accepts the infinite thresholds that LightGBM writes for missing values,
  and reads every number to its last digit.
- Missing categories and values within 1e-35 of zero go the way LightGBM sends
  them, so the scores are the same as those of LightGBM.
- `geo.annotate_header` is `false` by default, and responses from the WAF, the
  honeypot and the generated `robots.txt` carry no `X-Aenebris-*` header.
- The package metadata names the license of the repository, AGPL-3.0-or-later.

### Removed

- The keys `ddos.max_concurrent_streams` and `ddos.reuse_port`. Take them out of an
  existing file, or the proxy does not start.

## 0.1.0.0 - YYYY-MM-DD
