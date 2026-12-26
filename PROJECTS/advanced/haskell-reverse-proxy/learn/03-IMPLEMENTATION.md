<!-- ©AngelaMos | 2026 -->
<!-- 03-IMPLEMENTATION.md -->

# Aenebris: Implementation

This chapter follows one request from `curl` to a server and back, and stops at every function that matters. Code is named by file and function. Open the files next to this page. All paths are under `src/Aenebris` unless something else is said, and `...` marks a place where lines are left out.

## Reading the Haskell

You can follow this chapter without knowing Haskell. These tables hold the symbols that come up more than once. Skim them now, and come back when a line looks strange. The rarer ones are explained where they appear.

**Calling functions**

| You see | It means |
|---|---|
| `f a b` | call `f` with two arguments; if `f` wants more of them, you get a function that waits for the rest |
| `f $ g x` | `f` of the result of `g x`; the `$` saves parentheses |
| `f . g` | a new function: first `g`, then `f` |
| `` x `f` y `` | `f x y`, with the name in the middle |
| `(+ 1)`, `` (`elem` names) `` | a function that waits for its left side: "plus one", "is one of `names`" |
| `\x -> ...` | a function without a name that takes `x` |
| `const x` | a function that ignores what it is given and returns `x` |
| `Map.lookup` | the function `lookup` from the module `Map` |

**Doing things in order**

| You see | It means |
|---|---|
| `do` | the lines below are steps, done from top to bottom |
| `x <- action` | do it and call the result `x` |
| `pure x` | do nothing, with `x` as the result |
| `f <$> action` | do it and apply `f` to the result |
| `a >> b`, `a >>= f` | do `a`, then `b`; do `a` and hand its result to `f` |
| `forM list`, `mapM f list` | do something for each element; if the name ends in `_`, the results are dropped |
| `newIORef x` | make a variable that can change later, and put `x` into it |
| `modifyTVar' v f` | replace what is in the variable `v` with `f` of it |

**Values and choices**

| You see | It means |
|---|---|
| `f :: A -> B -> C` | `f` takes an `A` and a `B` and returns a `C` |
| `IO C` | a `C` that you get by doing something, such as reading from the network |
| `data T = A \| B` | a type `T` with two possible values |
| `Nothing`, `Just x` | a value that may be missing |
| `Left e`, `Right x` | an error, or a result |
| `case x of`, then `A -> ...` | look at `x` and take the line that fits |
| `maybe d f x` | `d` if `x` is missing, otherwise `f` of its value |
| `either f g x` | `f` of the error, or `g` of the result |
| lines like `\| size > 10 = ...` | the first one whose condition is true decides; `otherwise` is always true |
| `[]`, `first : rest` | an empty list; a list with at least one element |
| `_` | something that does not matter here |
| `a <> b` | two lists or two texts, one after the other |
| `bkTokens bucket` | the field `bkTokens` of the record `bucket` |
| `RateSpec{..}` | all fields of a record, each under its own name |
| `request { method = m }` | a copy of `request` with one field changed |
| `let`, `where` | names for parts of the calculation |

## The run

In the first terminal, put a listener in the place of the test server. It prints what it receives and says `hi`:

```bash
python3 -u - <<'EOF'
import socket
server = socket.create_server(("127.0.0.1", 8000))
while True:
    connection, _ = server.accept()
    print(connection.recv(65536).decode())
    connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi\n")
    connection.close()
EOF
```

Run `just https` in the second terminal and one command in the third:

```bash
curl -k https://localhost:8443/hello
```

`curl` prints `hi`. The first terminal shows two requests, and another health check every ten seconds:

```
GET /health HTTP/1.1
Host: 127.0.0.1:8000
Accept-Encoding: gzip

GET /hello HTTP/1.1
Host: localhost:8443
User-Agent: curl/8.14.1
Accept: */*
x-ja4h: ge20nn020000_5594a17e7e7e_000000000000_000000000000
```

The first one is a health check, which the proxy sent on its own. The second is yours, and it has changed on the way. `curl` spoke HTTP/2 inside TLS, and the server received HTTP/1.1 in the clear. There is one new field at the end. The rest of the chapter explains how that came about.

## Before the first request

### A parser that knows its keys

`main` in `app/Main.hs` loads the file, validates it, and passes the result on. If one of the two fails, the program prints the reason and ends with exit code 1.

The loading has a trick worth copying. A usual parser asks for the keys it wants and ignores all others, so a typo goes unnoticed. You could keep a list of allowed keys next to the parser, and one day the two would differ. `Config/Section.hs` makes the list and the parser one thing:

```haskell
data Section a = Section ![Key] !(Object -> Parser a)
...
instance Applicative Section where
  pure value = Section [] (const (pure value))
  Section keys f <*> Section others x =
    Section (keys <> others) (\object -> f object <*> x object)

section :: String -> Section a -> Value -> Parser a
section name (Section keys parse) = withObject name $ \object ->
  case filter (`notElem` keys) (KeyMap.keys object) of
    []          -> parse object
    unknown : _ -> fail (unknownName "key" (map toText keys) (toText unknown))
```

A `Section` is a pair: the keys it reads, and how to read them. (The `!` only says that a part is worked out right away.) The `instance` teaches Haskell what the operator `<*>` means for sections. It joins two of them, and the lists of keys grow together. Before `section` reads anything, it looks for keys that are not on the list. The first one it finds is `unknown`, and the parsing ends there with a message.

A real section then looks like this, from `Config.hs`:

```haskell
instance FromJSON HealthCheck where
  parseJSON = section "health_check" $ HealthCheck
    <$> required "path"
    <*> required "interval"
```

Whoever adds a field here has also added its key to the list. There is no second place to forget.

`interval` is not kept as text. Its parser accepts `10s`, `5m` or `1h`, turns it into seconds, and refuses everything outside of one second to 24 hours. After that point the program holds an `Interval`, and an `Interval` is always good.

### One list for two readers

`initProxyState` in `Proxy.hs` turns the values into a running state. The important lines are these:

```haskell
  upstreams <- forM (configUpstreams config) $ \upstream -> do
    backends <- zipWithM createRuntimeBackend [0..] (upstreamServers upstream)
    balancer <- createLoadBalancer (strategyFor upstream) backends
    checker  <- forM (upstreamHealthCheck upstream) $ \hc ->
      startHealthChecker (umFresh managers)
        ...
        backends
    pure (upstreamName upstream, balancer, checker)
```

`[0..]` numbers the servers from zero. The second `forM` runs over a health check that may be missing, so its steps happen once or not at all.

`backends` appears twice. The balancer and the health checker get the same list with the same `TVar`s inside, so what the checker writes, the balancer reads. If each made a list of its own, both would work perfectly, and a dead server would keep its visitors.

### Certificates before connections

`startProxy` starts a thread for every listener. For the TLS listener, `createTLSSettings` in `TLS.hs` loads the two files and asks three questions. Can they be read? Can the library sign with this kind of key? Do the two belong together? The last one is answered by `belongsTo`:

```haskell
belongsTo :: PubKey -> PrivKey -> Bool
belongsTo (PubKeyRSA public) (PrivKeyRSA key) = RSA.private_pub key == public
belongsTo (PubKeyEC public) (PrivKeyEC key) = case ecPrivKeyCurve key of
  Nothing    -> False
  Just curve -> pubkeyEC_pub public `elem`
    pointEncodings curve (ECC.generateQ curve (privkeyEC_priv key))
...
belongsTo _ _ = False
```

The function has an entry for each kind of key, and the first that fits is used. It computes the public key that belongs to the private one and compares it with the certificate. For elliptic curves there are two ways to write the same point, a long one and a short one, so it compares with both. The last line means that an RSA certificate with an elliptic key is a mismatch too, whatever the numbers say.

A listener with several names (`createSNISettings`) checks every pair in the same way. It also reads the chosen files again for each connection. If you replace a certificate and its key there, the next visitor gets the new one without a restart. A listener with a single certificate keeps the one it started with.

`listenerSettings` in `Proxy.hs` hands the limits for connections and header sizes to Warp. Plain and TLS listeners use the same function, so both get the same limits. The version of HTTP still makes a difference. Warp applies `max_header_bytes` to HTTP/1.1 only, and over HTTP/2 the library's own limit of 64 KB counts, whatever the file says.

One setting has a side effect. Warp ends an HTTP/2 connection that has been quiet for `slowloris_seconds`, even if a server is still thinking about the answer. A server may take 30 seconds, so the default is 35, and `http2Enabled` switches HTTP/2 off when the file sets 30 or less. [02-ARCHITECTURE.md](./02-ARCHITECTURE.md#how-it-fails) shows what the visitor would get otherwise.

The limit for connections has a trap of its own. Warp tells the proxy when a connection opens and when it closes, and it reports the end of a refused connection as well. A plain counter would go down for a visitor who was never let in, and with a limit of 2, five of eight connections stayed open in a test. `ConnLimit.hs` therefore keeps a set of the connections that it let in:

```haskell
release ConnLimiter{..} slot =
  modifyTVar' clHeld (Map.update without (slotIP slot))
  where
    without slots =
      let left = Set.delete slot slots
      in if Set.null left then Nothing else Just left
```

Taking something out of a set in which it never was changes nothing. An address without connections disappears from the map, so the map does not grow forever.

The plain listener on port 8080 has only one answer, a redirect. `redirectPortFor` finds the port to name in it: `redirect_port` if the file has one, and the first TLS listener otherwise.

## The request arrives

`curl` connects to port 8443. During the handshake it says which name it wants and that it can speak HTTP/2. Warp reads the first request and calls the outermost stage.

### Is this one request?

`framingGuard` in `Middleware/Framing.hs` is the first stage that can say no:

```haskell
framingGuard app received respond = case framingError req of
  Nothing     -> app req respond
  Just reason -> do
    logRefusal (remoteHost req) reason
    answered <- respond (refusal status400 reason)
    if httpVersion req == http20 then pure answered else throwIO ThreadKilled
  where
    req = withoutTrailingSpace received
```

Look at the line with `http20`. In HTTP/2, requests are separate streams, so a bad one can be refused alone. In HTTP/1.1, the next bytes in the connection may be the hidden half of the bad request. Ending the thread makes Warp hang up, and nobody will read them.

The conditions stand in `framingError`, one below the other:

```haskell
framingError req
  | not (isToken (requestMethod req)) = Just "invalid method"
  | not (isAbsolutePath target)       = Just "invalid request target"
  | not (all (isToken . CI.original . fst) headers) = Just "invalid header name"
  | any (BC.any (`BC.elem` lineBreaking) . snd) headers =
      Just "invalid header value"
  | not (null codings || isReadAsChunked) = Just "unsupported transfer-encoding"
  | not (null codings || null lengths) =
      Just "both content-length and transfer-encoding"
  | not (all isBodyLength lengths)    = Just "invalid content-length"
  | otherwise                         = Nothing
```

Our request came in over HTTP/2, and that is where the first four conditions matter most. HTTP/2 can carry a method such as `GET /admin HTTP/1.1` with a line break behind it. Written out as HTTP/1.1, it would become a request line of its own. `isToken` lets only letters, digits and a few signs through.

`isBodyLength` accepts digits only, and compares the announced number with the length that Warp has worked out. It also refuses numbers that would turn negative later: `18446744073709551615` is `-1` to a program that counts with signed 64-bit numbers.

### Through the other stages

The file of this run has no rate limit, no jail and no honeypot, so only two more checks follow. The early-data check finds no `Early-Data` field. The firewall compares the path and the query with its patterns, finds nothing, and the score stays at zero.

## Choosing a server

### Which route?

`proxyApp` in `Proxy.hs` asks `selectRoute`:

```haskell
selectRoute config hostHeader requestPath = do
  host      <- hostHeader
  route     <- routeFor host <|> routeFor (withoutPort host)
  pathRoute <- find (pathMatches requestPath . pathRoutePath)
                    (sortBy (comparing (negate . T.length . pathRoutePath))
                            (routePaths route))
  pure (route, pathRoute)
  where
    routeFor host = find
      ((== CI.mk host) . CI.mk . TE.encodeUtf8 . routeHost)
      (configRoutes config)
```

Each step of this `do` looks for something that may be missing. As soon as one finds nothing, the whole function returns `Nothing`, and the visitor gets a `404`. `a <|> b` means `a`, or `b` if `a` found nothing.

`curl` sent `localhost:8443`. No route has that name, so the second attempt goes without the port and finds `localhost`. `CI.mk` makes the comparison ignore upper and lower case. Among the paths of the route, the longest that fits wins, which is why they are sorted by length.

Everything here is compared as bytes. The names from the file are turned into bytes, and the request is never turned into text. A path does not have to be valid UTF-8, and a decoder that trips over one would turn a strange request into an error of the proxy.

### A detour: the bucket

If the path had a `rate_limit`, this is where it would be checked. A bucket in `RateLimit.hs` is two numbers: how many tokens it held, and when that was. Nothing refills it in the background. The tokens that have dripped in since are worked out when somebody asks:

```haskell
tokensAt :: RateSpec -> POSIXTime -> Bucket -> Double
tokensAt RateSpec{..} now bucket =
  min rsCapacity (bkTokens bucket + max 0 elapsed * rsRefillPerSec)
  where
    elapsed = realToFrac (now - bkLastRefill bucket)
```

`checkLimit` does the rest in one transaction. It finds the bucket, computes the tokens, and takes one if it can:

```haskell
      hasRoom = Map.size buckets < maxClassesPerClient
      pathClass
        | hasRoom || Map.member requested buckets = requested
        | otherwise = overflowClass
      refilled = maybe cap (tokensAt rlSpec now) (Map.lookup pathClass buckets)
...
  if refilled >= 1
    then do
      keep (refilled - 1)
      pure (Allowed (refilled - 1))
    else do
      keep refilled
      pure (Denied (if rate > 0 then (1 - refilled) / rate else 0))
```

`requested` is the path class of the request, a term from the concepts chapter. A client that already has 64 of them gets `overflowClass` for every new one. `Denied` carries the seconds until the next token, which become `Retry-After`. A client that is not known yet starts with a full bucket. That is also why the sweeper may forget full buckets.

### Whose turn?

`upstreamApp` finds the balancer and calls `selectBackend`. With one server the choice is easy. With several and different weights, this is the smooth round robin from the concepts chapter, in `LoadBalancer.hs`:

```haskell
selectWeightedRR LoadBalancer{..} = atomically $ do
  let backends = V.toList lbBackends
  healthy <- filterM isHealthy backends
  case healthy of
    [] -> pure Nothing
    chosen -> do
      forM_ chosen $ \rb ->
        modifyTVar' (rbCurrentWeight rb) (+ rbWeight rb)
      tagged <- mapM
        (\rb -> (\w -> (w, rb)) <$> readTVar (rbCurrentWeight rb))
        chosen
      let (_, picked) = maximumBy (comparing fst) tagged
          totalWeight = sum (map rbWeight chosen)
      modifyTVar' (rbCurrentWeight picked) (subtract totalWeight)
      pure (Just picked)
```

`atomically` around the whole block is what makes it correct. Every read and write inside happens at one moment for everybody else.

The request is then wrapped into `trackConnection` from `Backend.hs`. It adds one to the server's open requests before, and takes one away after:

```haskell
trackConnection rb action =
  bracket_
    (atomically $ do
      modifyTVar' (rbActiveConnections rb) (+ 1)
      modifyTVar' (rbTotalRequests rb) (+ 1))
    (atomically $ modifyTVar' (rbActiveConnections rb) (subtract 1))
    action
```

`bracket_` runs the last part whatever happens in the middle, a crash or a visitor who leaves included. A plain "add, work, subtract" would miss one now and then, and `least_connections` would avoid a server because of visitors who left long ago.

## Asking the server

### Opening, with a way out

`forwardRequest` in `Upstream.hs` is short, because each of its lines carries weight:

```haskell
forwardRequest managers timeouts address req respond = do
  pauseTimeout req
  bracket (tryJust upstreamFailure open) (mapM_ HTTP.responseClose) $
    either (refuse address respond) (relayResponse timeouts address req respond)
  where
    open = do
      request <- forwardedRequest timeouts address req
      HTTP.responseOpen request
        { HTTP.responseTimeout = responseTimeoutMicro
            (tcUpstreamReadSeconds timeouts * microsPerSecond)
        } (managerFor managers req)
```

- `pauseTimeout` stops Warp's own clock for this request while the proxy waits for the server. The clock runs again while Warp reads a body from the client and while it writes a piece to it. There the proxy has a limit of 60 seconds as well, and the shorter one counts. By default that is Warp's, with 35.
- `responseOpen` sends the request and reads only the head of the answer. The body stays in the socket.
- `tryJust upstreamFailure` turns the failures of the network into a value, a `Left`. Other errors are bugs and are not caught.
- `bracket` closes the answer at the end, however the end comes about.
- `either` splits the two outcomes. A `Left` becomes `504` if it was a question of time, and `502` for everything else.

### What the server gets to see

`forwardedRequest` builds the new request. The header fields come from `upstreamHeaders`:

```haskell
upstreamHeaders req =
  [(hAcceptEncoding, "") | isNothing (lookup hAcceptEncoding kept)]
    <> kept
    <> [(ja4hHeaderName, renderJA4H (computeJA4H req))]
  where
    kept = without [hContentLength, hExpect, ja4hHeaderName]
      (endToEnd (requestHeaders req))
```

`endToEnd` removes the fields for one hop and everything that the client named in `Connection`, with one exception. `Host` stays, because an HTTP/1.1 request without it is not valid. Three more go away: the length, because the proxy writes its own; `Expect`, because Warp answers that itself; and `X-JA4H`, so that no client can bring its own fingerprint. Only then is the real one added.

The odd first line is a list with one field in it if the condition behind the `|` is true, and an empty list if not. It switches something off. `http-client` asks for compressed answers unless told otherwise. If the client did not ask, the server must not be asked either, or the client gets a page that it cannot read. The health check, which does not pass through this function, still has that `Accept-Encoding: gzip` in the output above.

The fingerprint in the last line comes from `Fingerprint/JA4H.hs`. `ge20nn020000` reads as `GET`, HTTP/2.0, no cookie, no referer, 02 header fields, and no language. Behind it stand three short hashes: the names of the fields in their order, the names of the cookies, and the cookies with their values. Zeros mean that there were none. HTTP/2 needs care here. The client sends the host as `:authority`, and Warp turns that into a `Host` field that the client never wrote, so `sentHeaders` takes it out before anything is counted.

The path goes through `escapeTarget`. It writes every byte that may not stand in a request line as `%XX`, and leaves the rest alone. `%2F` stays `%2F`, because decoding it would turn one path into another.

### Which connection?

```haskell
managerFor managers req
  | isRepeatable = umPooled managers
  | otherwise    = umFresh managers
  where
    isRepeatable = requestMethod req `elem` [methodGet, methodHead, methodOptions]
      && case requestBodyLength req of
           KnownLength size -> size == 0
           ChunkedBody      -> False
```

A manager is the object in which `http-client` keeps its open connections. The library repeats a request on its own if the connection came from that pool and turned out to be closed. That is welcome for our `GET`. The second manager keeps no idle connections, so nothing sent through it can ever be repeated.

## Passing the answer back

The server has answered `200`. `relayResponse` copies the body to the client:

```haskell
      complete <- newIORef False
      setHTTP2Data req $ Just defaultHTTP2Data
        { http2dataTrailers = resetUnless complete }
      handle endReset $ respond $
        responseStream code relayed $ \write flush ->
          (`onException` HTTP.responseClose upstream) $ do
            let copy = do
                  chunk <- nextChunk
                  unless (BS.null chunk) $ do
                    toClient (write (byteString chunk) >> flush)
                    copy
            flush
            copy
            writeIORef complete True
```

`copy` is the heart of the proxy: take a piece, stop if it is empty, write it, start again. The `flush` before it sends the head while there is no body yet, so that the client of a live stream sees at once that it has been accepted. `upstream` is the server's answer here, and `onException` closes it if something in the block fails. `endReset` ends the thread of an HTTP/2 stream that was reset in the middle.

Both sides have a clock. A client that takes no more pieces is cut off after 35 seconds. That is Warp's clock, which runs during every write. `toClient` has a limit of its own, 60 seconds, and it counts only if `slowloris_seconds` is above 60. `nextChunk` gives the server its time:

```haskell
    idleSeconds
      | isStreamingResponse code headers = tcStreamingResponse timeouts
      | otherwise                        = tcUpstreamReadSeconds timeouts

    nextChunk = handleJust upstreamFailure (breakOff address "a response") $
      within idleSeconds (throwHttp ResponseTimeout)
        (HTTP.brRead (HTTP.responseBody upstream))
```

`idleSeconds` is an hour for an answer that may be a live stream, and 30 seconds for every other. `within` gives up on the read after that time, and `breakOff` writes the reason into the log and ends the transfer.

You can watch the server's clock run out. Stop both programs. This server promises ten bytes, sends five, and falls silent:

```bash
python3 -u - <<'EOF'
import socket, time
server = socket.create_server(("127.0.0.1", 8000))
connection, _ = server.accept()
connection.recv(65536)
connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
time.sleep(60)
EOF
```

Start `just run` and ask with `curl http://localhost:8081/`. `hello` appears at once. After 30 seconds `curl` gives up, and the proxy says why:

```
curl: (18) end of response with 5 bytes missing
```
```
ERROR: 127.0.0.1:8000 broke off a response: ResponseTimeout
```

That was HTTP/1.1, where the proxy can only hang up before the promised end. Over HTTP/2 the error leaves the block, and the HTTP/2 library answers it with a reset of the stream. Either way, half a file cannot pass for a whole one.

The variable `complete` makes sure of that a second time. It starts as `False`, and only the last line of the block sets it to `True`. HTTP/2 allows fields behind the body, which are called trailers, and the library asks for them right before it marks the normal end of a stream. `resetUnless` answers that question. It has no fields to send. It looks at `complete`, and if the block did not get to its last line, it throws, and the stream is reset instead of ended.

### The last stop

On its way out the answer passes `addHeaders` in `Middleware/Security.hs`. It adds each policy that the server has not sent itself:

```haskell
addHeaders config overTLS headers =
  filter (not . isHidden) headers <> filter isMissing policies <> server
  where
    isHidden (name, _) =
      name == hServer || (scRemovePoweredBy config && name == "X-Powered-By")
    isMissing (name, _) = isNothing (lookup name headers)
...
    policies = catMaybes
      [ ("Strict-Transport-Security", ) <$> (guard overTLS *> scHSTS config)
...
      ]
```

`policies` is a list with one entry for each policy. `guard overTLS *> scHSTS config` is the configured value if the connection uses TLS, and `Nothing` otherwise. The part in front of it adds the name of the field, and `catMaybes` leaves out the entries that are `Nothing`.

`curl` prints `hi`. From the handshake to the last byte, nothing was stored.

## Meanwhile: the health checker

While all this happened, another thread had its own rhythm. This is `healthCheckLoop` in `HealthCheck.hs`:

```haskell
healthCheckLoop manager config backends = forever $ do
  outcomes <- mapConcurrently (performHealthCheck manager config) backends
  zipWithM_ (recordOutcome config) backends outcomes
  threadDelay (hcInterval config * microsPerSecond)
```

`performHealthCheck` never throws for a server that is down. A refused connection is a result here. If it were an exception, the first dead server would end the loop, and nobody would check anything again.

The three states live in `recordFailure` and `recordSuccess` in `Backend.hs`:

```haskell
  case state of
    Healthy -> do
      let newFailures = failures + 1
      writeTVar (rbConsecutiveFailures rb) newFailures
      when (newFailures >= maxFailures) $
        transitionToUnhealthy rb
    Recovering ->
      transitionToUnhealthy rb
    Unhealthy ->
      pure ()
```

A success on a `Healthy` server sets the counter back to zero, so two failures today and one tomorrow do not add up.

## A second run: the WebSocket

`just ws-sse` starts the demo, and `just ws-test` sends an upgrade through it. `upstreamApp` recognizes the two fields and calls `forwardUpgrade` in place of `forwardRequest`:

```haskell
    either (refuse address respond) $ \(backend, answer) ->
      if HTTP.responseStatus answer == switchingProtocols101
        then respond (responseRaw (tunnel timeouts address req backend answer)
                                  upgradeUnsupported)
        else relayResponse timeouts address req respond answer
```

The `if` is the defense against the Kubernetes hole. Any answer but `101` goes through the same `relayResponse` as a normal page.

After a `101`, `relayBothWays` in `Tunnel.hs` takes over:

```haskell
relayBothWays idleSeconds client backend = do
  lastMove <- getMonotonicTime >>= newIORef
  either (const IdleForTooLong) (const ClosedByPeer) <$> race
    (waitUntilIdle (fromIntegral idleSeconds) lastMove)
    (race_ (relay lastMove client backend) (relay lastMove backend client))
```

Three threads run at once: one copies from the client to the server, one copies back, and one watches the clock. A WebSocket on which nothing moves for an hour is closed. `race` ends all three as soon as one is done. The watcher does not wake up for every message. It sleeps until the earliest moment at which the hour could be over, looks again, and sleeps for what is left.

## The extra checks in the code

**The firewall** (`WAF/Engine.hs`) decides in one small function. The result has two possible values, and there is no third one for "not sure":

```haskell
decisionFromScore hasBlock score threshold matches
  | hasBlock = Deny score matches
  | score >= threshold = Deny score matches
  | otherwise = Allow
```

`hasBlock` is for the three rules that need no points, such as a second `Host` field. The rules themselves are a list of values in `WAF/Patterns.hs`.

**The honeypot** (`Honeypot.hs`, `honeypotMiddleware`) compares the path with its traps and answers a hit itself. The address goes to jail only if the action says so, the address is not on the list of exceptions, and there is a jail. The log line ends with `jailed=yes` or `jailed=no`, so you can tell.

**The jail** (`DDoS/IPJail.hs`) is a map from an address to an end time. `isJailed` compares with the clock at each request, so a sentence ends on time even if the sweeper has not come by yet. The length comes from the section that sends an address there, or else from `ddos.jail_cooldown_seconds`. `honeypotFor` and `geoFor` in `Proxy.hs` decide that.

**The heap watcher** (`DDoS/MemoryShed.hs`, `startMemoryShedPoller`) asks the runtime once a second how much memory is in use. The runtime keeps such statistics only if the program starts with `-T`, which `aenebris.cabal` arranges. Without them, the proxy refuses to start with a memory budget. A limit that cannot measure anything would only look like one.

**The bot detector** (`ML/`) is a chain that no running proxy uses yet. `extractFeatures` turns a request into 28 numbers. `parseEnsemble` reads a model in the text format of LightGBM and returns `Left` with the line and the key for whatever it does not understand. `walkTree` follows the branches, and `calibrate` turns the score into a probability. `runEngine` ends with one of three words: human, bot, or challenge for the cases in between.

## Mistakes that are easy to make here

1. **Adding your own field too early.** Put it in front of `endToEnd`, and a client can remove it with `Connection`.
2. **Answering twice.** `respond` may be called once. When the first piece is out, a late error must break the transfer. A second answer would land in the middle of the first.
3. **Forgetting the second clock of HTTP/2.** `pauseTimeout` works for one request. The connection around it has a clock that nobody can pause. It ends the connection after 35 seconds without a byte, even while a server is still thinking. An event stream that may be quiet for longer has to send a comment line (`:`) now and then. Over HTTP/1.1 it may be quiet for an hour.
4. **Turning bytes into text.** Paths and host names from strangers need not be valid UTF-8.
5. **One large transaction.** `purgeRefilled` cleans up client by client. A single transaction over all of them would start again whenever a request comes in, so a busy limiter would never be cleaned.
6. **A second policy beside the first.** A browser applies every `Content-Security-Policy` that it receives. Adding a stricter one to a page that has its own breaks the page.
7. **A honeypot key in one place only.** The `honeypot` section has a parser of its own. A new key also has to go into the list in `honeypotSection` in `Config.hs`, or the proxy will not start with it.
8. **Trusting `least_connections` without a health check.** The table with 261 errors is in the concepts chapter.

## How the tests cover it

```bash
just test
```

```
Finished in 10.9055 seconds
543 examples, 0 failures
```

`test/Spec.hs` tests functions alone: the parser, the bucket, every firewall rule with one attack each, the model against the scores of the original library. The more interesting part tests the whole proxy from outside. `test/Harness.hs` contains a server that records what it receives, and clients that write raw bytes, because no decent HTTP library would send what an attacker sends. A test reads like a story, for example this one in `ProxySpec.hs`:

```haskell
  it "runs a POST once when the backend dies before answering" $
    through diesOnOrder $ \port backend -> do
      warmUp port
      status <$> http1 port "POST" "/order" ["Content-Length: 0"] ""
        `shouldReturn` "502"
      orders <- filter ((== "POST /order HTTP/1.1") . requestLine)
        <$> received backend
      length orders `shouldBe` 1
```

`through` starts the server and the proxy, both on free ports. `warmUp` leaves an open connection in the pool. Then the server dies in the middle of an order, and the test counts how many orders it had received.

`TunnelSpec.hs` does the same for WebSockets, and `CommandSpec.hs` starts the finished program and reads its log.

**Do the tests notice?** Break something and see. In `forwardUpgrade`, replace the comparison with `switchingProtocols101` by `True` and run one test:

```bash
just test-match "passes nothing to the backend after a refusal"
```

```
       expected: [1,1]
        but got: [2,0]
```

The test sends an upgrade that the server refuses with `403`, and right behind it a request for `/admin` on a host that the proxy does not know. It counts the `403` and the `404` that come back. With the check in place, the second request gets the proxy's own `404`. Without it, the server answered both. Put the comparison back.

`just test-match "streaming"` runs one group. `just ci` compiles everything again with warnings as errors and runs the whole suite.

## When something goes wrong

- **`502` or `504`?** `502` means that there was no usable answer, `504` that there was none in time. The line beginning with `ERROR:` names the server and the cause. If there is no such line, the server itself has sent the status.
- **What does the server really receive?** Use the listener from [The run](#the-run).
- **HTTP/2 or HTTP/1.1?** Compare `curl --http1.1` with plain `curl`. On a port without TLS, `curl --http2-prior-knowledge` speaks HTTP/2 as well.
- **A line without a tag** comes from a library. `HandshakeFailed (Error_Protocol "TLS1.1 is not supported" ProtocolVersion)` is a client that is too old. `InsecureConnectionDenied` is a client that spoke plain HTTP to the TLS port. `ClientClosedConnectionPrematurely` is one that connected and said nothing.
- **A page without its scripts** usually means the default `Content-Security-Policy`. The overview shows what the browser says.

[04-CHALLENGES.md](./04-CHALLENGES.md) is where you change all this.
