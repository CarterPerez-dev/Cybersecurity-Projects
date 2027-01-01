<!-- © AngelaMos | 2026 | 03-IMPLEMENTATION.md -->

# Implementation Walkthrough

This document walks through the actual code that implements the architecture in [02 - Architecture](02-ARCHITECTURE.md). For each major piece I'll cite the file paths, the relevant function/type names, and the design decisions baked into the implementation. The point is not to read every line — it's to know exactly where to look when you want to extend or debug a specific behaviour. Read time is roughly 25-30 minutes.

---

## Wiring (`backend/cmd/canary/main.go`)

This is the file you read first to understand how the pieces connect. `run()` does the following, in order:

1. **Load config.** `config.Load(configPath)` starts from defaults in the code, reads `config.yaml`, overlays env vars via koanf, checks the result in `validate`, and returns a `*config.Config`. If anything is wrong, the error names all of it at once and the backend stops here.
2. **Set up logger.** `setupLogger(cfg.Log)` builds a `*slog.Logger` configured for JSON or text output at the configured level, then `slog.SetDefault(logger)` makes it the package-default.
3. **Configure trusted proxies.** `middleware.SetTrustedProxyCIDRs(cfg.Server.TrustedProxyCIDRs)` parses and stores the CIDRs that `RealIP` is allowed to trust.
4. **Open the port of the MySQL decoy.** If `cfg.MySQL.Enabled` is true, `listenForMySQL` opens the TCP listener. If that fails, `run` returns the error and nothing else is started. Otherwise the form would offer `mysql` tokens that could never report a hit.
5. **Initialise telemetry.** `initTelemetry(ctx, cfg, logger)` builds the OpenTelemetry SDK + OTLP gRPC exporter if `OTEL_ENABLED` is true, and makes it the global tracer provider. The spans come from the `Tracing` middleware, which uses the global provider. The exporter uses TLS unless `OTEL_INSECURE` is true.
6. **Open Postgres.** `core.NewDatabase(ctx, cfg.Database)` creates the connection pool (pgx + sqlx) and gives up if a ping is not answered within five seconds. `core.RunMigrations(db.SQLDB())` runs the goose migrations in `backend/internal/core/migrations/`.
7. **Open Redis.** `core.NewRedis(ctx, cfg.Redis)` returns a `*core.Redis` with the go-redis client, after a ping has worked. A hook in that client, `redisWatch`, gives every command one second. If Redis has not answered by then, it counts as away: the commands that follow fail at once with `ErrRedisAway`, and a goroutine pings Redis until it answers. Without the hook, a Redis that hangs would cost every request five seconds per question, and creating a token asks up to five. `ContextTimeoutEnabled` is set as well, because go-redis otherwise ignores the deadline of a context while it waits for an answer.
8. **Start GeoIP.** `startGeoIP(ctx, cfg, logger, &wg)` returns a `geoip.Lookuper` and a closer. `geoip.Open` opens what an earlier start has left in the directory: one database for country, region and city, one for the ASN and its owner. On the very first start there is nothing, and that is no error. The event service works without them, and only the fields of a missing database stay empty. `RunUpdateLoop` then downloads the databases that are missing or from an earlier month, see [GeoIP](#geoip-backendinternalgeoip). It runs in a goroutine, so a slow or failed download doesn't hold up anything else.
9. **Build event + notify stacks.** `newWebhookSender` and `core.NewSpool` come first, because several parts share what they return. The spool keeps [the writes that Postgres can't take at the moment](#the-spool-backendinternalcorespoolgo). `buildEventStack` constructs the `notify.Service` worker pool, registers the Telegram and webhook senders, and builds the `event.Service` that ties everything together.
10. **Build HTTP deps.** `buildHTTPDeps` constructs the Turnstile verifier, the health handler, the token service (with the generator registry and the webhook sender's URL check), and the token HTTP handler.
11. **Mount the router.** `mountRouter` builds the `*server.Server` (chi router shell) and registers every route under the right middleware chain.
12. **Spawn the MySQL decoy.** `spawnMySQLDecoy` runs `mysql.Serve`, the accept loop, in a goroutine, with the listener from step 4.
13. **Spawn the retention loop.** `spawnRetentionLoop` starts the `event.Service.RunRetentionLoop` goroutine, which runs every `cfg.Notify.RetentionInterval` (five minutes) unless that or `cfg.Notify.RetentionLimit` is 0.
14. **Serve.** `srv.Start()` runs in a goroutine; the main goroutine waits on the signal context (`signal.NotifyContext(SIGINT, SIGTERM)`).
15. **Graceful shutdown.** When a signal arrives, `stopServing` calls `srv.Shutdown(ctx, drainDelay)`, which flips the health endpoint to not-ready, waits `drainDelay` for load balancers to stop sending traffic, then shuts down the HTTP server. The MySQL listener and the two loops are bound to the signal's context and stop by themselves. Then `drainAndClose` takes over.

The order inside `drainAndClose` matters, because each step still needs what the next one closes. First it waits for the MySQL logins that are in progress, because each may record one more event. That takes 20 seconds from the signal at most, 10 for the login and 10 for the hit, which is no longer than the HTTP server gets. Then the last hits and their alerts have 15 seconds together. `spool.Settle` waits until Postgres has taken what it has not taken yet, while the workers go on sending. Such a hit can bring one more alert, if its token could not be looked up before, and that is why the alert queue stays open until now. `notifySvc.Shutdown` closes it, sends what is queued, cancels what is left when the time is up, and stores how each alert went. `spool.Shutdown` waits for those notes too, and logs everything that is still not stored as lost. Only after that does it flush the traces and close Redis and Postgres. If the database were closed first, an alert that had been delivered would stay `pending` in the table for good.

If you only read one file in the codebase, this is the one.

---

## Generator Interface (`backend/internal/token/contract.go`)

Every token type implements this interface:

```go
type Generator interface {
    Type() Type
    Generate(ctx context.Context, t *Token, baseURL string) (Artifact, error)
    Trigger(ctx context.Context, t *Token, r *http.Request) (*event.Event, *TriggerResponse, error)
}

type Artifact struct {
    Kind             ArtifactKind  // KindURL | KindFile | KindText | KindConnectionString
    URL              string
    Filename         string
    Content          []byte
    ContentType      string
    ConnectionString string
    DestinationURL   string        // slowredirect only
}

type TriggerResponse struct {
    StatusCode   int
    ContentType  string
    Body         []byte
    ExtraHeaders map[string]string
}
```

`backend/internal/token/generators/generator.go` repeats these names as aliases, so the packages below it can write `generators.Artifact`.

Generators are stateless beyond a few config values baked at construction (e.g. `mysql.Generator` keeps the public host and port of the decoy). The registry at `backend/internal/token/generators/registry/registry.go` is just a `map[token.Type]Generator` populated at startup. Next to it, `Disabled` looks at the settings and gives a reason for each type that they rule out: `mysql` without the listener, and `pdf` if `PUBLIC_BASE_URL` is too long to fit into the file. The API lists such a type with its reason and refuses to make one.

The same generator handles both creation (`Generate`) and trigger (`Trigger`). That keeps each type's logic in one file. The exceptions are `mysql` (HTTP `Trigger` returns `ErrHTTPTriggerNotSupported`; real triggering happens via TCP) and `slowredirect` (whose page sends the fingerprint in a second request, `POST /c/{id}/fingerprint`, which `HandleFingerprint` in `token/handler.go` answers).

---

## Generators, One By One

### `webbug` (the simplest one)

**File:** `backend/internal/token/generators/webbug/generator.go`

```go
//go:embed asset/pixel.jpg
var pixelBytes []byte
```

`Generate` returns a `KindURL` artifact pointing at `{baseURL}/c/{t.ID}`. `Trigger` returns the embedded JPEG (a visible 368x368 picture, whatever its file name says) with `Cache-Control: no-store, no-cache, must-revalidate, max-age=0` and `Pragma: no-cache`. The event captures `SourceIP` (via `middleware.RealIP(r)`), `UserAgent`, and `Referer`.

This is the template every other HTTP-triggered generator follows.

### `pixel` (the shared helper)

**File:** `backend/internal/token/generators/pixel/pixel.go`

Not a generator; a shared 43-byte transparent GIF that the PDF, DOCX and envfile generators use as their response body. The package exposes `ContentType = "image/gif"` and a `Clone()` helper that returns a fresh `[]byte` copy so handlers don't accidentally mutate the shared slice.

`token.PixelResponse()` in `backend/internal/token/pixel.go` wraps it into a complete response. The trigger handler sends the same one for a token ID that does not exist, so for these three types the answer doesn't show whether an ID is real. That is the enumeration resistance described in [01 - Concepts](01-CONCEPTS.md#enumeration-resistance), which also says where it ends. `TestBuild_QuietTokensAnswerLikeAnUnknownID` compares the status, headers and bodies.

Why separate from webbug's JPEG? A web bug is planted as a picture and is meant to be seen. The other three responses turn up where nobody asked for one: in the footer of a document, in a PDF reader, in the output of a metrics client. A single transparent pixel is the least conspicuous thing to send there.

### `pdf` (byte-exact substitution)

**File:** `backend/internal/token/generators/pdf/generator.go`

The key constants:

```go
const (
    placeholderRoot   = "HONEY_TRACK_URL_PADDED_TO_FIXED_WIDTH"
    PlaceholderLength = 76
    padChar           = "_"
    queryPadPrefix    = "?p="
)

//go:embed template/template.pdf
var pdfTemplate []byte
```

The template (written by `cmd/buildpdftemplate/main.go`, which has pdfcpu check the result, and compared with it by a test) has the literal `HONEY_TRACK_URL_PADDED_TO_FIXED_WIDTH___________________________________________________` (76 bytes) baked into a `/AA /O /URI` page-open action.

`Generate` builds `triggerURL`, refuses to proceed if it exceeds 76 bytes (`MaxBaseURLLength`, from which `Disabled` in the registry gets its limit, is what they leave for the base URL), pads it with `?p=____...` to be exactly 76 bytes, and runs `bytes.Replace(pdfTemplate, placeholder, padded, 1)`. Two defensive checks then guard against template corruption:

```go
if len(out) != len(pdfTemplate) {
    return ..., fmt.Errorf("pdf: substitution changed byte length")
}
if !bytes.Contains(out, []byte(triggerURL)) {
    return ..., fmt.Errorf("pdf: substitution did not embed trigger URL")
}
```

Both should be unreachable if the template is correct, but they catch a class of regressions where someone updates the template without re-running `buildpdftemplate`.

`padTriggerURL` is worth flagging because the padding strategy has a corner case: if the URL is exactly 75 bytes (one short of the placeholder length), `?p=` plus zero padding chars is impossible because `?p=` is 3 bytes itself. The function falls back to padding with underscores directly:

```go
case needed >= len(queryPadPrefix):
    return triggerURL + queryPadPrefix +
        strings.Repeat(padChar, needed-len(queryPadPrefix))
default:
    return triggerURL + strings.Repeat(padChar, needed)
```

The plain-underscore tail is technically a malformed URL but PDF readers won't fetch it as a URL anyway — the page-open action invokes the URL via the `/URI` value verbatim, so the underscore-padded one resolves to the same path on our server with garbage trailing chars that we ignore.

### `docx` (ZIP rewrite)

**File:** `backend/internal/token/generators/docx/generator.go`

The whole thing is `patchTemplate(docxTemplate, triggerURL)`. It:

1. Opens the embedded `template.docx` as a `zip.Reader`.
2. Opens a `bytes.Buffer` and a `zip.Writer` writing into it.
3. Iterates every entry in the input ZIP.
4. Replaces `HONEY_TRACK_URL` with the trigger URL wherever it occurs in the entry. The template has it in two parts: in the `INCLUDEPICTURE` field of `word/footer2.xml`, and in `word/_rels/footer2.xml.rels`, as the target of the external image that the footer draws.
5. Calls `w.Create(f.Name)` and writes the body.
6. Closes the writer (which finalises the central directory).

Step 5 looks trivial, but the compression method decides who can open the file. ZIP entries can be `Store` (no compression) or `Deflate` (DEFLATE-compressed). `zip.Writer` writes an entry before it knows its size, so it flags the entry and puts the size behind it, in a data descriptor. LibreOffice refuses the whole document if a `Store` entry has that flag. `w.Create` always compresses with Deflate, and so does `cmd/builddocxtemplate`. `TestGenerate_EveryEntryIsDeflated` keeps it that way.

Why no length check like in PDF? DOCX is forgiving — the central directory records sizes per-entry, so changing one entry's length doesn't break offsets in other entries. The `zip.Writer` recomputes the central directory from scratch.

The template itself is generated. Its XML lives in `cmd/builddocxtemplate/main.go`; after changing it, run `go run ./cmd/builddocxtemplate -out internal/token/generators/docx/template/template.docx` in `backend/`. A test compares the two, so a forgotten rebuild fails.

### `envfile` (recipes + canary line)

**File:** `backend/internal/token/generators/envfile/generator.go`

`Generate` workflow:

```go
keys := extractIncludeKeys(t.Metadata)          // ["aws", "db"] if absent
triggerURL := baseURL + "/c/" + t.ID
sections := buildSections(keys, triggerURL)     // per-recipe blocks + canary block
shuffleSections(sections)                       // crypto/rand Fisher-Yates
body := renderSections(sections)                // puts NODE_ENV=production on top
```

The canary block is:

```go
sections = append(sections, []recipes.EnvLine{
    {Comment: "Internal monitoring (Datadog-style integration)"},
    {Key: "INTERNAL_METRICS_ENDPOINT", Value: triggerURL},
    {Key: "INTERNAL_METRICS_TOKEN",
     Value: "tok_live_" + recipes.RandomAlnumMixed(32)},
})
```

Note that the comment uses "Datadog-style integration" specifically. It explains *why* this `.env` would contain a `INTERNAL_METRICS_ENDPOINT`, so an attacker reading the file accepts it as a plausible production config detail and tries to ping it.

A comment that promises a metrics integration also invites a real client, and those send POST requests to paths like `/api/v1/series`. So `/c/{id}` and everything below it fires for every HTTP method that nginx lets through, and `Trigger` puts `request_method`, `request_path` and `request_query` in the event's `extra`. They tell a person with `curl` from an application that loaded the file.

**Recipes** (`backend/internal/token/generators/envfile/recipes/`):

| File | Produces |
|------|----------|
| `aws.go` | `AWS_ACCESS_KEY_ID=AKIA...` (`AKIA` and 16 base32 chars), `AWS_SECRET_ACCESS_KEY=` (30 random bytes, 40 base64 chars), `AWS_REGION=`, `AWS_S3_BUCKET=prod-data-backups` |
| `db.go` | `DATABASE_URL=postgres://...@db.internal:5432/...`, `REDIS_URL=redis://...@cache-prod.internal:6379/0` |
| `github.go` | `GITHUB_TOKEN=ghp_...` (`ghp_`, 30 random chars and their 6-char checksum: 40 in all), `GITHUB_DEPLOY_KEY=`, `GITHUB_OWNER=`, `GITHUB_REPO=` |
| `stripe.go` | `STRIPE_SECRET_KEY=sk_live_...`, `STRIPE_PUBLISHABLE_KEY=pk_live_...`, `STRIPE_WEBHOOK_SECRET=whsec_...` |

The fake values are deliberately constructed to *look* legitimate (AKIA-prefix for AWS, ghp_-prefix for GitHub, sk_live_-prefix for Stripe) without being valid credentials. They are scenery and set off nothing: an attacker who tries them hears from the real provider that they are invalid, and this server hears nothing. With luck the next thought is "the creds are stale, let me try the next one in this file", and the next one is our canary.

Two of the formats have a detail that a plain random string gets wrong, and anybody can check both without a network connection. AWS key IDs are base32, so the digits 0, 1, 8 and 9 never occur; the gitleaks rule is `AKIA[A-Z2-7]{16}`, and a key with a 9 in it is not reported. The last six characters of a GitHub token are the CRC32 of the 30 before them, written in base62 (`githubChecksum`).

`shuffleSections` is a crypto/rand-driven Fisher-Yates over the section slice. Using crypto/rand instead of `math/rand` is overkill for this purpose, but it gives an unpredictable section order that doesn't reveal a generator seed if an attacker collected many sample artifacts and pattern-analysed them.

### `kubeconfig` (text/template render)

**File:** `backend/internal/token/generators/kubeconfig/generator.go`, with template at `template.yaml.tmpl`

The template:

```yaml
apiVersion: v1
kind: Config
current-context: {{.ClusterName}}
clusters:
- name: {{.ClusterName}}
  cluster:
    server: {{.APIServerURL}}
contexts:
- name: {{.ClusterName}}
  context:
    cluster: {{.ClusterName}}
    user: {{.UserName}}
users:
- name: {{.UserName}}
  user:
    token: {{.Token}}
```

`Generate` fills in `APIServerURL = baseURL + "/k/" + t.ID` and `Token = t.ID`. `ClusterName` and `UserName` are the constants `prod-cluster` and `svc-backup-reader`, the same in every token. The names matter: `svc-backup-reader` sounds like a real service account, "honeypot-user" would not. There is no `insecure-skip-tls-verify` in there, so `kubectl` checks the certificate of an `https` URL. With a certificate it doesn't trust, it gives up before it sends a request, and nothing is recorded. Give your `PUBLIC_BASE_URL` a publicly trusted one.

The template file starts with the project's usual file header, written as a template comment (`{{- /* ... */ -}}`). `text/template` drops those, while a YAML comment would be copied into every kubeconfig and tell the intruder who made it. `TestBuild_NothingAnIntruderSeesNamesTheProject` checks the artifact and the response of every generator for such leftovers.

**The wildcard handler** (`handler.go` + `token/handler.go`):

```go
// in token/handler.go RegisterTriggerRoutes:
r.HandleFunc("/k/{id}", h.HandleTrigger)
r.HandleFunc("/k/{id}/*", h.HandleTrigger)
```

kubectl with a kubeconfig pointing at `https://canary.example.com/k/abc123xyz789` never asks for that path itself. `kubectl get pods` first wants to know what the cluster offers and sends `GET /k/abc123xyz789/api?timeout=32s`, five times in a row, before it gives up. That makes five events and one alert. `kubectl auth can-i --list` sends a POST to `/k/abc123xyz789/apis/authorization.k8s.io/v1/selfsubjectrulesreviews`. The `/*` wildcard and `HandleFunc`, which takes every method, catch whatever kubectl appends. nginx has to let all of it through as well: `prod.nginx` declares the location as `^~ /k/`, because its rules for dot files and images would otherwise answer a request for `/k/{tokenID}/.well-known/openid-configuration` or for a config map called `logo.png`, and the backend would never hear of it.

The kubeconfig generator's `Trigger` answers the way a Kubernetes API server answers somebody without permissions: status 403 and a JSON `Status` object. The message says what was refused, and somebody who works with Kubernetes knows its three forms by heart:

```
GET /api                                   forbidden: User "svc-backup-reader" cannot get path "/api"
GET /api/v1/namespaces/default/pods        pods is forbidden: User "svc-backup-reader" cannot list resource "pods" in API group "" in the namespace "default"
GET /api/v1/namespaces/default/pods/web-1  pods "web-1" is forbidden: User "svc-backup-reader" cannot get resource "pods" in API group "" in the namespace "default"
```

`readAPIRequest` in `apirequest.go` takes the path apart by the rules of the real server (`requestinfo.go` in `k8s.io/apiserver`). It finds out whether the path leads to a resource at all, to which group and namespace, and whether to one object or to a list. A list can be about one object too, with `?fieldSelector=metadata.name=web-1`, and then the refusal has its name in it. The user is the one from the file if the request has credentials. `kubectl` sends the token along, but only over `https`. Without credentials the refusal is for `system:anonymous`, as it would be there. From the attacker's perspective, the cluster is real and the account just lacks the rights — same trick as the MySQL token. A token ID that does not exist gets the same answer.

### `mysql` (real wire protocol)

**Files:** `backend/internal/token/generators/mysql/protocol.go`, `server.go`, `handler.go`, `generator.go`

The four files split cleanly:

- `protocol.go` — pure functions: `BuildHandshakeV10`, `ReadClientAuth`, `BuildAccessDeniedErr`, `wrapPacket`, `readPacket`. No I/O dependencies; everything takes `io.Reader`/`io.Writer` or `[]byte`. This is testable in isolation and the test file (`protocol_test.go`) does exactly that — round-trips packets and checks every field.
- `server.go` — `Listen(ctx, addr)` opens the port, and `Serve(ctx, listener, handler)` accepts the logins: it runs `handler.HandleConnection(ctx, conn)` in a goroutine per connection. `places` counts the open connections, 128 at most, and how many of them each network has. A connection that gets no place is closed at once, and the log says where it came from. After a failed `Accept` the loop waits before it tries again. When the context ends, the listener is closed and `Serve` waits for the connections that are still open.
- `handler.go` — `Handler.HandleConnection(ctx, conn)` is the per-connection logic.
- `generator.go` — `Generate` produces the connection string artifact. `Trigger` returns `ErrHTTPTriggerNotSupported` because MySQL doesn't go through the HTTP trigger path.

**The handshake sequence** in `handler.go`:

```go
func (h *Handler) HandleConnection(ctx context.Context, conn net.Conn) {
    ctx = context.WithoutCancel(ctx)
    sourceHost := remoteHost(conn)
    auth := h.refuseLogin(ctx, conn, sourceHost)       // everybody gets this
    conn.Close()
    if auth == nil {                                   // there was no login
        return
    }
    if tokenID, ok := strings.CutPrefix(auth.Username, "canary_"); ok {
        h.recordHit(ctx, tokenID, sourceHost, auth)    // only if the token exists
    }
}

func (h *Handler) refuseLogin(ctx, conn, sourceHost) *ClientAuth {
    conn.SetDeadline(time.Now().Add(connectionDeadline))    // 10s
    h.writeHandshake(conn)                  // send HandshakeV10
    auth, err := ReadClientAuth(conn)       // read client auth response
    if err != nil {
        return nil
    }
    h.writeAccessDenied(conn, auth, sourceHost)
    return auth
}
```

Three decisions in there are easy to undo by accident:

- **The refusal has no condition.** `root`, an unknown `canary_` name and a real token all end in `writeAccessDenied`. If only real tokens got an answer, one try with `root` would expose the decoy, and nobody would be told about it. The server version is out before any username comes in, so it can't depend on one either; it has to be a string that ordinary servers send.
- **The hit is recorded after the connection is closed.** Until then nothing asks the database, so every login is refused equally fast, and a database that hangs can't use up the 10 seconds. `TestHandleConnection_TheRefusalDoesNotWaitForTheDatabase` sends its login in the ninth second and has both queries take four.
- **The context is detached.** The one that is passed in ends with the first `SIGTERM`. A login that is halfway through at that moment still has to be recorded, so `WithoutCancel` cuts it loose. Finding the token then has 5 seconds, and `Record` has 5 of its own. If Postgres doesn't answer in that time, `recordHit` hands the search over to `RecordLater`, as the trigger handler does.

The `extra` JSONB stored on the event records the username, the client's reported capabilities and its charset. Different attackers' tools have different capability fingerprints: with a database name in the command, the `mysql` 8.4 CLI reports `0x19bfa28d`, MariaDB's 11.4 client `0x00bfa28d`, and Go's `go-sql-driver/mysql` 1.9 `0x001aa28d`. The capability fingerprint is forensic gold.

**The error packet** in `protocol.go`:

```go
func BuildAccessDeniedErr(auth *ClientAuth, sourceHost string) ([]byte, error) {
    usingPassword := "NO"
    if auth.PasswordUsed {                            // the client sent a hash
        usingPassword = "YES"
    }
    msg := fmt.Sprintf(
        `Access denied for user '%.48s'@'%s' (using password: %s)`,
        auth.Username, sourceHost, usingPassword,
    )
    var payload bytes.Buffer
    payload.WriteByte(0xff)                           // ERR packet marker
    binary.LittleEndian.PutUint16(buf[:], 1045)       // MySQL error 1045
    payload.Write(buf[:])
    payload.WriteByte('#')                            // SQL state marker
    payload.WriteString("28000")                      // SQL state for auth fail
    payload.WriteString(msg)
    return wrapPacket(payload.Bytes(), seqIDServerErr)
}
```

Error code 1045 with SQL state 28000 is the standard MySQL auth-failure code. The message format is verbatim what a real MySQL server emits. If you ran a real MySQL and connected with a wrong password, you'd see the same text byte-for-byte. That includes the last word, which depends on whether the client sent a password at all, and `%.48s`, because MySQL cuts a long username at 48 characters in this message.

### `slowredirect` (HTML interstitial + fingerprint)

**Files:** `backend/internal/token/generators/slowredirect/generator.go`, `template.html`, and `HandleFingerprint` in `backend/internal/token/handler.go`

**`Generate`** builds a `KindURL` artifact pointing at `/c/{tokenID}` (same as webbug) and adds the destination, so that the operator can check it. The interesting part is `Trigger`.

**`Trigger`** renders `template.html`, which is embedded in the binary and parsed at startup, with two values:

```go
type pageData struct {
    Destination    string    // the operator's destination URL
    FingerprintURL string    // "/c/{tokenID}/fingerprint"
}
```

The parser is `html/template`, not the `text/template` that the kubeconfig uses. The destination is text from a request, and here it lands in a script and in an attribute. `html/template` knows both places and escapes the value for each. With `text/template`, the destination `https://example.com/</script><script>alert(1)</script>` would run its own code in this page.

The page's inline script:

1. Collects what a browser tells any script: screen and window size, colour depth, time zone, languages, platform, CPU cores, plugin names, Do Not Track, the referrer, and the vendor and renderer that WebGL reports.
2. POSTs it as JSON to `FingerprintURL` and waits for the answer. The request has `keepalive` set, which tells the browser to finish it even if the visitor closes the page meanwhile.
3. Runs `window.location.replace(Destination)`, whether the POST worked or not.

So there is no fixed pause. The visitor waits for one small request and moves on, usually before they notice the page. A browser without JavaScript follows the `<meta http-equiv="refresh">` in the `<noscript>` part. That hit is recorded as well, only without a fingerprint.

The CSP header is set explicitly:

```
Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'
```

This locks the page down so that even if the destination is an attacker-controlled URL passed through the operator's `metadata.destination_url`, the interstitial cannot be coerced into loading external scripts or making cross-origin XHRs.

**`HandleFingerprint`** in `backend/internal/token/handler.go` receives the POST:

```go
func (h *Handler) HandleFingerprint(w http.ResponseWriter, r *http.Request) {
    id := chi.URLParam(r, urlParamTokenID)
    if id == "" || h.fingerprintRecorder == nil || !isDeclaredJSON(r) {
        w.WriteHeader(http.StatusNoContent)
        return
    }

    limited := http.MaxBytesReader(w, r.Body, fingerprintBodyMaxBytes)
    var raw json.RawMessage
    if err := json.NewDecoder(limited).Decode(&raw); err != nil ||
        !isFilledObject(raw) {
        w.WriteHeader(http.StatusNoContent)
        return
    }

    ctx, cancel := outliveClient(r)         // the visitor is about to leave
    defer cancel()
    h.fingerprintRecorder.AttachFingerprint(ctx, id, middleware.RealIP(r), raw)
    w.WriteHeader(http.StatusNoContent)
}
```

The fingerprint always returns 204 No Content — even on error. That's deliberate: if the attacker's network panel shows the fingerprint POST returning 400 or 500, they might notice. 204 with empty body is the most boring response possible.

`AttachFingerprint` writes the JSON blob to the *same event row* that the original trigger created, by updating `events.extra` for the last event matching `(token_id, source_ip)` in the 30 seconds before the POST. That's why the manage page shows the fingerprint together with the hit, folded up under `more details`: it's the same row. What counts is when the POST came in, and not when Postgres takes it. So a fingerprint that had to wait still finds its event, and doesn't end up on a visit that came after it. "Last" goes by `triggered_at` and not by `id`, because a hit that had to wait is stored after later ones and gets a higher ID than they have.

`isDeclaredJSON` asks for `Content-Type: application/json`, which the page's script sends. Any website can make its visitors' browsers send a form or plain text to this address, but for JSON the browser first asks the server for permission, and this one doesn't give it. So another site can't write into your evidence through somebody else's browser.

The page's script is not the only thing that can call this endpoint; the attacker can too, with any body. In Postgres, merging an object with `[]` or `1` gives an array, and the manage page expects an object. `isFilledObject` therefore lets nothing else through, and the UPDATE in `event/repository.go` checks again with `jsonb_typeof`. It merges as `$3::jsonb || extra`, so on a name clash the value the server recorded wins. Size is limited twice: a body may have 8 KB, more than any browser sends here, and the UPDATE skips a row whose `extra` already holds 4 KB. One full fingerprint fits, and repeated calls cannot make the row grow without end.

**No enumeration resistance for slowredirect:** an unknown token ID gets the 1x1 GIF, a real one gets this page. They can't look the same, because the page exists to send the visitor somewhere.

---

## The Trigger Handler (`backend/internal/token/handler.go`)

`HandleTrigger` is the function called for every request to `/c/{id}` or `/k/{id}` and to any path below them, whatever the method: `HandleFunc` registers a route for every method chi knows, and the `AnyMethod` middleware brings the others there as well. The one exception is `POST /c/{id}/fingerprint`, a more specific route that chi prefers. The shape:

```go
func (h *Handler) HandleTrigger(w http.ResponseWriter, r *http.Request) {
    id := strings.TrimRight(chi.URLParam(r, urlParamTokenID), "_")
    if id == "" {
        http.NotFound(w, r)
        return
    }

    came := time.Now().UTC()
    ctx, cancel := outliveClient(r)         // 5s, detached from the request
    defer cancel()

    tok, err := h.svc.GetByID(ctx, id)      // nil, nil if there is no such token
    if core.CanWorkLater(err) {
        h.recordLater(id, came, r)          // Postgres is away, look again later
    }
    evt, resp := h.answer(ctx, id, tok, r)  // the generator's answer, or the GIF
    if evt != nil {
        evt.TriggeredAt = came
        h.events.Record(ctx, tok, evt)
    }

    h.writeTriggerResponse(w, r, resp)
}
```

Several things to note:

**The client's connection doesn't matter.** `r.Context()` is cancelled the moment the client hangs up, and a query that uses it fails. An attacker could send the request, close the connection and never be recorded. `outliveClient` detaches the context from the request and gives it 5 seconds instead. `HandleFingerprint` does the same.

**There is always an answer.** `answer` falls back to `PixelResponse()` when there is no generator for the request and when the generator returns an error, as `mysql` does for every HTTP request. An error page would tell the attacker that this ID is special.

**An outage doesn't lose the hit.** Without its token a request cannot be judged: it may be a hit, or a scanner that guesses. `recordLater` makes a copy of the request and gives `RecordLater` a function that looks the token up and asks its generator for the event. `net/http` reuses parts of a request as soon as the handler returns, which is why it has to be a copy. The function runs until Postgres has answered. If there is no such token, that was all; if there is one, the event is recorded with the time at which the request came. `came` is taken before the lookup, because that alone can last 5 seconds.

**Trailing underscore trim.** `strings.TrimRight(id, "_")` handles the PDF padded URL — recall that PDF tokens have `?p=____` padding appended. Most readers strip the query string but some malformed readers send the underscores as part of the path. Trimming `_` is a tolerance for that.

**A disabled token still records.** `POST /api/admin/tokens/{id}/disable` mutes a token, and `enable` undoes it. The handler doesn't look at the flag at all, so the attacker gets the same response as before. `Token.NotifyInfo` passes it on as `Muted`, and `event.Service.Record` stores the event as `muted` and sends no alert. The decision sits there because the MySQL listener calls the same function, so one rule covers both protocols.

**DELETE is something else.** `DELETE /api/m/{manageId}` removes the token's row, and `ON DELETE CASCADE` removes every event with it. There is no undo. During an incident, disable the token instead.

**The link in an alert cannot delete.** Each token has two UUIDs, `ManageID` and `ViewID`. `GetManage` takes either one and sets `can_delete` in the response, so the page knows whether to show the delete button. `DeleteManage` takes only the `ManageID`. `Token.NotifyInfo` hands the `ViewID` to the senders and leaves the `ManageID` out, which means that a new alert channel can't leak it by mistake.

**The manage routes tell "not found" from "broken".** An ID that is not a UUID gets a 404 without a query, since Postgres would refuse to compare it, and the answer would be a 500. If the token is there but its events can't be read, `GetManage` answers with an error. An empty list would tell the operator that nothing has touched the trap. `writeFailure` picks the status, here and in the admin API: 503 with `SERVICE_UNAVAILABLE` if `CanWorkLater` says that Postgres is away, because trying again can help, and 500 if Postgres has refused the query, because it can't.

**`resolveGenerator` looks at the path first.** Under `/k/` the kubeconfig generator answers every ID, whatever the token's type is and whether it exists or not. If a `docx` token answered with its GIF there, one request would show that the ID is real. Under `/c/` the token's type decides, and an ID that doesn't exist has no generator, which leads to the GIF.

**Event recording is synchronous.** As covered in the architecture doc, `h.events.Record` runs *before* `writeTriggerResponse`. That costs the visitor the time of one insert, typically less than 10 ms, and never more than the 5 seconds that `Record` has.

---

## Event Service (`backend/internal/event/service.go`)

`Service.Record` is the choreographer. The flow:

```go
func (s *Service) Record(ctx context.Context, info NotifyInfo, evt *Event) error {
    ctx, cancel := context.WithTimeout(
        context.WithoutCancel(ctx), recordTimeout,    // 5s
    )
    defer cancel()

    s.prepare(ctx, info, evt)                  // GeoIP, HitID and NotifyStatus
    refusal := s.spool.Write(ctx, core.Write{  // nil also if it has to wait
        TokenID:  evt.TokenID,
        SourceIP: evt.SourceIP,
        What:     describeHit(evt.TriggeredAt),
        Do:       s.insertionOf(*evt),
    })
    s.alert(info, evt, refusal)                // Notify, if the event is pending
    return refusal
}
```

`prepare` gets the status from `initialStatus`, which answers one question: should this hit alert somebody? A muted token gives `muted`. Otherwise the dedup gate decides between `pending` and `deduped`. Two properties follow from the order of the steps:

- **Suppressed hits are persisted too.** The status is only a column in the row. The manage page lists them like any other hit, with the status `deduped` or `muted`; it's just that no alerts fired for them.
- **A failed insert does not swallow the alert.** `alert` runs either way. If Postgres is away, the event waits in the spool, and `Record` is done. If the event can never be stored, the function from `insertionOf` at least counts the hit, and the caller logs the error. `alert` then clears the `HitID`, so `notify.Service` knows that there is no row to write the outcome to.

`RecordLater` takes the same steps for a hit whose token could not be looked up, all of them in one write of the spool. The lookup comes first. Once it has worked and the alert is on its way, only the insertion is repeated, so nobody is alerted twice.

`Insert` in `repository.go` is one statement for two things. A `WITH` clause adds the event, and the `UPDATE` of the token's `trigger_count` takes its row from there. So it can't happen that one has worked and the other has not. And when a hit is stored a second time, which `ON CONFLICT (hit_id) DO NOTHING` ignores, there is no row to take, and it is not counted either.

The `dedupGate` function runs one Lua script in Redis, `claimWindow`:

```lua
if redis.call('SET', KEYS[1], 1, 'NX', 'PX', ARGV[1]) then
    return 1                                  -- first hit
end
redis.call('INCR', KEYS[1])                   -- duplicate
redis.call('SADD', KEYS[2], ARGV[2])
redis.call('PEXPIRE', KEYS[2], ARGV[1])
return 0
```

`KEYS[1]` is `DedupKey(tokenID, sourceIP)`, for example `dedup:trigger:abc:1.2.3.4`, `KEYS[2]` is `dedup:active:abc`, and the arguments are the window in milliseconds and the source network. Redis runs a script from start to end without letting another command in, and keys don't expire halfway through it. That is the reason for the script. As two separate commands, the `INCR` could arrive just after the key had expired and create it again without an expiry, and then this source would be silent for good. `TestService_Record_WindowAlwaysCloses` lets the key expire at exactly that point.

`DedupKey` runs the address through `clientip.Network`, which returns an IPv4 address unchanged and shortens an IPv6 address to its /64 (`dedup:trigger:abc:2001:db8:1:2::/64`). The rate limiters use the same function.

The lines after the `if` only run on duplicates. They collect the source networks in a set, and `CountActiveDedup` asks for its size via `SCARD`. That is the number of `silenced sources` on the manage page: networks, not hits.

`DeliveryFailed` is the other end of the gate. `notify.Service` calls it for every alert that did not get through, and it cuts the key's remaining time to 30 seconds with `EXPIRE key 30 LT`. `LT` means "only if that is less than now", so a window that is about to end is not made longer, and a key that is already gone stays gone.

The retention loop runs in its own goroutine (`RunRetentionLoop`) on a ticker, every five minutes. On each tick it calls `repo.PruneToLimit(perTokenLimit)`, which cuts every token back to that many events. That bounds Postgres storage for high-volume tokens. The query numbers a token's events from both ends and deletes a row only if it is outside the newest nine tenths and outside the oldest tenth. If it kept only the newest, an attacker who noticed the canary could send a hundred more requests and have the record of the first visit deleted for them. A sweep that is not done when the next one is due is given up on.

---

## The Spool (`backend/internal/core/spool.go`)

[Why it exists](02-ARCHITECTURE.md#when-postgres-does-not-answer) is in the architecture document. Here is how it works. A write is a function, with what the spool has to know about it:

```go
type Write struct {
    TokenID  string
    SourceIP string                          // together with TokenID: the visit
    What     string                          // for the log, "alert is sent"
    InTurn   bool                            // it builds on an earlier one
    Do       func(ctx context.Context) error
}

func (s *Spool) Write(ctx context.Context, w Write) error {
    if w.InTurn && s.hasOthersOfVisit(w) {
        s.Keep(w)                            // it would come too early
        return nil
    }
    err := w.Do(ctx)
    if !CanWorkLater(err) {
        return err                           // done, or refused for good
    }
    s.Keep(w)
    return nil
}
```

`Keep` puts the write into a slice behind a mutex. The first one starts a goroutine, `work`, which ends when the slice is empty, so in normal operation there is none. It takes the first write and gives it 5 seconds. If that fails, `letOthersGoFirst` moves all writes of this visit to the end, in the order they have among themselves, and `work` waits a second.

- **Why the visit goes to the end.** A row can be locked while the rest of the database works. With a plain queue, one such row would hold up everybody.
- **When the goroutine ends.** `removeFirst` takes the finished write out and returns how many are left, both under one lock. With none left, `work` ends. If it let go of the mutex first and looked again afterwards, a `Keep` in between would find an empty slice and start a second goroutine next to the first. Both would do the same write, and then each would remove one. `TestSpool_DoesOnceWhatComesInTheMomentItRunsEmpty` aims at that moment 20,000 times.
- **What a full spool drops.** The 513th write pushes one out, and `dropFromTheBusiest` decides which. It counts how many places each token and each network has taken, and picks the newest write of whoever has the most. If that is a network that has hit several tokens, or a token that was hit from several networks, the pair with the most comes first. The write that `work` has in hand, the first in the slice, is never picked. It may be done in the next moment, and then it would be stored and in the log as lost.
- **Who writes through it.** `Service.Record` and `Service.RecordLater` in `event/service.go` write the hits. Two small adapters in `main.go` write what belongs to a hit, `statusWriterAdapter` the outcome of an alert and `fingerprintRecorderAdapter` a fingerprint. Both set `InTurn`.
- **What makes a repetition harmless.** Nothing in the spool. Every `Do` has to be written so that a second time changes nothing, and with a `hit_id` in the event that is one `ON CONFLICT` for the insert and nothing at all for an UPDATE that sets a status.
- **How it is tested.** `spool_test.go` replaces Postgres by a struct that can hang, on a fake clock, so an outage of an hour takes no time. `TestIntegration_AHitDuringAnOutageIsStoredOnceItIsOver` in `cmd/canary/integration_test.go` uses the real one: it locks a table, sends a hit, and lets go.

---

## GeoIP (`backend/internal/geoip/`)

`enrichGeo` asks a `geoip.Service` where an address is, and `AttachGeoIP` in `event/entity.go` copies the answer into the event. The package has three files:

- `service.go` — `Open` opens the files that are there. `Lookup` puts together what the two databases know about an address, and adds the name of their source.
- `source.go` — who publishes the databases and at which URL: `dbip()`, and `maxMind()` if there is an account ID and a license key. The two also pack their files differently: DB-IP compresses the database, MaxMind puts it into an archive together with its license.
- `update.go` — gets the files and keeps them current.

Each file is stored with its month in the name, for example `dbip-city-lite-2026-12.mmdb`. That makes "is there something newer?" a comparison of two names, which costs nothing, so `RunUpdateLoop` can ask every hour:

```go
func (s *Service) renew(ctx context.Context, src *source, db *database) {
    newest := time.Now().UTC().Add(-publishingTime)    // a day ago
    for age := range src.monthsToTry {                 // that month, then the one before
        month := ...
        path := s.pathOf(db.edition, month)
        if path <= db.path || ctx.Err() != nil {
            return                                     // the file in use is as good
        }
        if time.Now().Before(s.retryAt[path]) {
            continue
        }
        received, err := s.download(ctx, src, db, month, path)
        if err == nil {
            s.removeBefore(ctx, db.edition, path)      // the older files
            return
        }
        if ctx.Err() != nil {
            return
        }
        wait := updateInterval                         // an hour
        if received {
            wait = repeatInterval                      // a day
            s.retryAt[path] = time.Now().Add(wait)
        }
        s.logger.WarnContext(ctx, "geoip download failed", ...)
    }
}
```

`publishingTime` is there because DB-IP puts the files of a month online in the course of its first day. Should one still be missing after that, the file of the month before has to do, and an hour later the loop tries again.

**How long to wait after a failure** depends on what the attempt has cost. A server that can't be reached or answers 404 has cost nobody anything, so an hour is enough. Once the file has begun to arrive, which is what `received` says, the attempt costs DB-IP up to 60 MB of traffic, even if nothing comes of it because the connection breaks off, the file is damaged or the disk is full. Repeated every hour, that would be up to 1.4 GB a day, taken from somebody who gives the files away. So the loop leaves this one file alone for a day. The month before is still worth a try.

**With a MaxMind account** there are two sources. `Service` keeps them in the order of preference, each with two databases of its own. `Open` and `update` start with MaxMind and stop there if it has delivered both. Otherwise they go on with DB-IP, so a mistyped key doesn't cost you the locations. `sourceInUse` picks the source that has more databases, and MaxMind if both have as many. A lookup never mixes the two: an event has one `geo_source`, and the manage page gives the credit to that one.

**Replacing a file that is in use.** `download` takes four steps, and their order is the point:

1. Write to another name, `dbip-city-lite.part`. If the process is killed in the middle, what is left is half a file under a name that nobody opens, and the next attempt starts it over.
2. Open the result as a database. Unpacking it already fails if the end is missing. But a server can also deliver something complete that is no database at all, and only opening it shows that.
3. Rename it. Within one directory that is a single step for the file system, so there is no moment at which the final name holds half a file.
4. Put it into use with `use`.

Only then does `renew` delete the older files. If one of them has to stay, the log says `geoip old file not deleted`, and the download counts as one that worked. If any of the first three steps fails, `download` deletes what it has written. The old database has not been touched, and lookups go on with it. The two limits in `update.go` bound the rest: three hours for a server that stops sending, 512 MB for one that doesn't. Three hours are a lot, but the limit can't tell a server that hangs from a line that is slow, and at 8 KB/s the city file takes two.

**The lock in `Service`** looks like overkill for data that is only read. But the library maps a file into memory instead of loading it, which keeps 135 MB out of the heap, and closing a database takes that memory away. A lookup that is still reading at that moment does not get an error. The process crashes with a segmentation fault, and Go can't recover from that one. So `Lookup` holds `mu` for reading and `use` holds it for writing. Lookups never wait for each other, only for the instant in which a database is replaced. `TestLookup_AnswersWhileADatabaseIsReplaced` crashes without it.

---

## Notification Service (`backend/internal/notify/service.go`)

The structure:

```go
type Service struct {
    senders     map[string]Sender   // "telegram" → telegramSender, "webhook" → webhookSender
    status      StatusWriter        // writes back to event.notify_status
    onFailure   func(...)           // event.Service.DeliveryFailed, set in main.go
    sendTimeout time.Duration       // 30s default
    workers     int                 // 8 default
    queue       *fairQueue          // holds 256 waiting jobs by default
    dropped     *fairQueue          // jobs that did not fit, still to be marked failed
    workerWg    sync.WaitGroup      // tracks running workers
    droppedWg   sync.WaitGroup      // tracks the goroutine that empties dropped
    jobWg       sync.WaitGroup      // tracks in-flight + queued jobs
}
```

`Notify` is non-blocking:

```go
func (s *Service) Notify(info event.NotifyInfo, evt *event.Event) {
    s.jobWg.Add(1)
    dropped := s.queue.push(dispatchJob{info: info, evt: evt})
    if dropped == nil {
        return
    }
    if forgotten := s.dropped.push(*dropped); forgotten != nil {
        log "event stays pending"
        s.jobWg.Done()
    }
}
```

Dropping is the load-shedding mechanism. If the queue is full (suggesting all 8 workers are stuck on slow senders), a job is dropped rather than blocking the trigger handler. Which job goes is the interesting part, because `push` may return another one than it was given. Marking it as failed takes a command to Redis and an UPDATE, and the caller of `Notify` is an intruder's request that should not wait for either. So the job moves on to `dropped`, a second queue with one goroutine that calls `markFailed`.

**The queue** (`queue.go`) is not a channel. A channel is a single line, and one token with a hanging receiver could fill the line and hold every worker. `fairQueue` keeps a lane per token instead, behind one mutex:

- `pop` picks the lane that has waited longest for its turn, and passes over a lane that already has `workersPerToken` (2) jobs running.
- `push` goes over the limit for a moment and then removes the newest job from the longest lane. A token with one alert is not the longest lane when another has two hundred waiting.
- Workers sleep on a `sync.Cond` while there is nothing they are allowed to take.

Each worker is a simple consumer, and so is the goroutine for the dropped jobs. They differ in the queue and in what they do with a job, `dispatch` or `markFailed`:

```go
func (s *Service) work(queue *fairQueue, handle func(event.NotifyInfo, *event.Event)) {
    for {
        job, ok := queue.pop()
        if !ok {
            return
        }
        handle(job.info, job.evt)
        queue.done(job)
        s.jobWg.Done()
    }
}

func (s *Service) dispatch(info, evt) {
    ctx, cancel := context.WithTimeout(s.sendCtx, s.sendTimeout)
    defer cancel()
    sender, ok := s.senders[info.AlertChannel]
    if !ok { mark failed; return }
    if err := sender.Send(ctx, info, evt); err != nil { mark failed; return }
    mark sent, time.Now().UTC()
}
```

`markStatus` does not use the `ctx` from `dispatch`. When a send fails because its 30 seconds are over, that context is over as well, and a database write with it would fail too. So `markStatus` starts a new one with 5 seconds. The write goes [through the spool](#the-spool-backendinternalcorespoolgo) and finds the event by its `hit_id`, because an event that is still waiting to be stored has no other name.

`Shutdown` closes the queue. After that `push` turns every new job away, while the workers drain the jobs that are left and exit when `pop` returns false. If they are not done in time, `Shutdown` cancels `sendCtx`, the parent of every send's context, so each remaining alert fails at once and is stored as `failed` while the database is still open. The queue of the dropped jobs closes last, once no worker is left.

`Wait()` is provided for test code to flush all pending notifications before assertions, via `jobWg.Wait()`.

### Webhook Sender (`backend/internal/notify/webhook/sender.go`)

POSTs one JSON object per alert, put together by `buildEnvelope`:

```json
{
  "version": "1",
  "event": "canary.triggered",
  "token": {
    "id": "k7m2p9x4q1ab",
    "type": "envfile",
    "memo": "prod-creds",
    "manage_url": "https://canary.example.com/m/abcd1111-2222-3333-4444-555555555555"
  },
  "trigger": {
    "triggered_at": "2026-05-14T12:30:00Z",
    "source_ip": "203.0.113.45",
    "user_agent": "curl/8.7.1",
    "geo": { "country": "CA", "city": "Toronto", "asn_org": "Example Hosting" },
    "extra": {
      "request_method": "GET",
      "request_path": "/c/k7m2p9x4q1ab",
      "request_query": ""
    }
  }
}
```

`manage_url` is the read-only link from [the trigger handler section](#the-trigger-handler-backendinternaltokenhandlergo). `extra` depends on the token type.

**Checking the signature.** If `WEBHOOK_HMAC_SECRET` is set, the body is signed with HMAC-SHA256 and the signature goes into `X-Canary-Signature: sha256={hex}`. `just init` writes a random secret into both env files. Give the same value to your receiver and check every request there. Without that check, whoever learns the receiver's URL can send it forged alerts, for instance to hide a real one among them. In Python:

```python
import hashlib
import hmac


def is_from_canary(secret: str, body: bytes, signature: str) -> bool:
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(f"sha256={digest}".encode(), signature.encode())
```

`body` has to be the bytes as they arrived. Parsing the JSON and writing it out again changes the spacing, and with it the digest. `compare_digest` instead of `==` keeps the time of the comparison from telling a sender how much of a guessed signature was right.

**Retries** are via `cenkalti/backoff/v5` — exponential backoff with jitter, max 3 attempts within the 30-second timeout window, only retrying on transient errors.

What counts as transient is decided in one place for both senders, `ClassifyHTTPFailure` in `backend/internal/notify/retry.go`. A 5xx is worth another try, and so are 408, 425 and 429, which mean "not now". Any other 4xx means the request itself is wrong, so it is wrapped in `backoff.Permanent` and the sender gives up. If the reply names a wait, the error carries a `backoff.RetryAfterError` and the next attempt waits that long.

Every attempt starts with `validateURL`, which resolves the host and refuses every address that is not public. A failed lookup (`*net.DNSError`) counts as a network error and is retried. A blocked address is permanent. `token.Service.Create` calls the same check through `Sender.Validate`, so a URL that could never work is refused when the token is made.

**What counts as public** is in `wall.go`, next to the sender. For IPv4 that is everything except the ranges that IANA lists as not globally reachable. They are more than the well-known private ones: `169.254.169.254` hands out the credentials of a cloud server, and `100.64.0.0/10` is where providers and VPNs put their customers. For IPv6 it is the other way round, only the one block with public addresses is allowed. An IPv4 address can also be written inside an IPv6 one. On a network with a NAT64 gateway, `64:ff9b::a00:1` leads to `10.0.0.1`, so `isPublic` unpacks it and looks at that.

**A check before the request is not enough.** The name is looked up again when the connection is opened, and whoever owns the domain can give a different answer by then. A redirect never goes through `validateURL` at all. So the same check also stands in the dialer: `onlyPublic` is the `Control` function of the `net.Dialer`, which Go calls with the final address, after the lookup and before the first packet. `TestSender_ANameThatChangesLeadsNowhere` tries the first trick, `TestSender_ARedirectLeadsNowherePrivate` the second, and both demand that the private receiver has not seen a single connection.

`followWhilePosting` decides about redirects. A 307 or 308 repeats the POST at the new address and is followed, five times at most. For a 301, 302 or 303 Go's client would switch to a GET without a body, so the sender stops there and reports the failure. The function also removes the `Referer` header. Go would pass the first address on in it, and the next server would have the secret in its access log.

**The secret stays out of the log.** For many receivers the URL is the password (Slack, Discord, webhook.site), and for Telegram it contains the bot's token. It could get into the log in two ways, and `backend/internal/notify/secrets.go` deals with both:

- Go puts the URL into every error that `http.Client` returns. `WithoutURL` takes it out again.
- The receiver repeats it. An error page often names the path it was asked for, or only the last part of it, and Go quotes a reply that it can't parse. So a sender never logs what it got back. It returns the error, and `dispatch` runs the whole text through `withoutSecretsOf`, which puts `[hidden]` in the place of every part of the token's webhook path and query and of its bot token.

Parts of eight characters or more are replaced wherever they turn up. A shorter one is replaced only where it is a word of its own, or a path with `/v1/` in it would make `[hidden]beta` out of `v1beta`. Nobody can tell from outside whether `hooks` or `a1b2c3d` is the secret in `/hooks/a1b2c3d`, so both go. The price is that a word of our own can disappear as well: with `/webhook/` in the path, the line begins with `[hidden]: api error` instead of `webhook: api error`. The status code stays.

After a redirect the page can also name the address it was reached at, which the token doesn't have. `ClassifyHTTPFailure` hides that one in the same way. The view ID is hidden too, because some receivers answer a request they don't like with a copy of it, and the alert has the link to the manage page in it. The host name stays visible, because "no such host" doesn't help anybody without it. So use a receiver that has its secret in the path or the query, and not in the host name.

### Telegram Sender (`backend/internal/notify/telegram/sender.go`)

POSTs to `https://api.telegram.org/bot{TelegramBot}/sendMessage` with `chat_id={TelegramChat}` and a Markdown-formatted message. Retries are limited because Telegram returns proper status codes — a 403 means the bot doesn't have access to the chat, no amount of retries will help. A 429 is different: its body says in `retry_after` how many seconds to wait, and the sender does.

The message is MarkdownV2, and most of the values in it come from outside: the memo, the User-Agent, the names from the GeoIP database. `EscapeMD` puts a backslash in front of every character that MarkdownV2 reserves, and in front of backslashes themselves. That last one is easy to forget. Without it, the User-Agent `x\_y` would become `x\\_y`, which reads as an escaped backslash followed by the start of an italic passage that never ends, and Telegram would answer 400 to the whole alert.

---

## Middleware (`backend/internal/middleware/`)

Each file is small and single-purpose:

| File | What It Does |
|------|--------------|
| `anymethod.go` | Has chi route a method it doesn't know, such as `PROPFIND`, to the routes that take every method. For all other routes it stays a 405 |
| `tracing.go` | Starts one OpenTelemetry span per request, health checks excepted, names it after the chi route, and replaces the path in `url.path` with the route |
| `request_id.go` | Takes the client's `X-Request-ID` or generates a UUID, attaches it to the context, exposes it via `GetRequestID(ctx)` |
| `logging.go` | One slog line per request when it is done, with method, route, status, bytes and latency, plus the trace ID if there is a span. `GetLogger(ctx)` returns a logger whose lines carry the request ID, the method and the trace ID as well |
| `recovery.go` | `defer recover()` panic catcher; logs stack + returns 500 |
| `deadline.go` | Gives a request to the API 12 seconds (`server.request_timeout`), by a limit in its context. Every query and every check outside runs with that context and ends in time |
| `headers.go` | A CSP that lets an answer load nothing, HSTS (prod only), X-Frame-Options, Referrer-Policy, X-Content-Type-Options; CORS middleware reads `cfg.CORS`. The pages get their CSP from `prod.nginx` |
| `realip.go` | Finds the client address. Reads `CF-Connecting-IP`, `X-Forwarded-For` (from the right, skipping trusted proxies) and `X-Real-IP`, only if the immediate peer is in `TRUSTED_PROXY_CIDRS`, and returns nothing but valid addresses |
| `fingerprint.go` | `ExtractFingerprint(r)` = the first 16 hex digits of `sha256(RealIP(r) + "\|" + r.UserAgent())` |
| `ratelimit.go` | Token bucket via Redis (`go-redis/redis_rate`) keyed by a `KeyFunc`, `KeyByIP` being the client's network; counts in memory while Redis is down |
| `turnstile.go` | Reads response token from header `CF-Turnstile-Response` or JSON body field; calls `Verifier.Verify`. A failed challenge gives a 400, a check that didn't work a 503 and a log line |
| `operator_bearer.go` | Constant-time compare against `OPERATOR_TOKEN`; returns 404 on miss (not 401, to avoid revealing the endpoint exists) |

A few patterns worth absorbing:

**`OptionalHeader`** in `realip.go` returns `*string` — `nil` if empty, pointer to the value otherwise. This is for nullable DB columns (`user_agent`, `referer`), where NULL means that the client sent nothing. The value goes through `StorableText` first, which cuts it at 1024 bytes and replaces what a Postgres TEXT column rejects (NUL and invalid UTF-8) with U+FFFD. Use it for anything from a request that ends up in the database: a single `0xff` byte in a User-Agent is enough to make the INSERT fail.

**Bearer middleware returns 404, not 401.** This is a small but deliberate choice. A 401 confirms the endpoint exists and just rejects your credentials. A 404 makes the endpoint look like it doesn't exist at all. An attacker scanning your service for admin endpoints can't distinguish "no admin endpoint here" from "I don't have the bearer". The cost is that legitimate operator typos look like 404s in logs — but operators don't make many typos on the admin endpoint URL.

**A rate limit without Redis is still a rate limit.** While Redis is away, `allow` in `ratelimit.go` goes on with `localLimiter`, which applies the same limits but counts in the memory of the process. Refusing everything would turn a Redis outage into a service outage, and letting everything through would remove the limit just when something is wrong. `localLimiter` also has to forget clients, or its memory would grow with every new address. It forgets one only when its whole budget is back, because from then on a client it knows and one it has never seen are the same. The trigger routes have no rate limit in the first place, so neither state of Redis suppresses real attacker activity.

**`Tracing` goes first, but knows the route last.** A span is best named after the route (`GET /c/{id}`), because the path would give every token a name of its own. chi finds the route deep inside the chain, and it only sees a copy of the request, since `RequestID` and `Logger` add values to the context. So `Tracing` reads the pattern from chi's route context after the handler has run and writes it into its own request, where the OpenTelemetry middleware looks for it.

**No path gets into the log or a span.** The path of the manage page is the key to it. `Logger`, `Recovery` and `Tracing` therefore all take the route from `routeOf`, also for a request that has no route, and the handlers of the manage page log an error without the ID. The lines about a hit or an alert do name the token (`token_id`), because you need the ID to find the token in the admin API or to mute it. That ID can delete nothing, and whoever has the artifact knows it anyway.

---

## Frontend (`frontend/src/`)

The shape is two routes:

```
/                  pages/landing/index.tsx
/m/:manageId       pages/manage/index.tsx
```

**State management:** TanStack Query for *everything* server-touching. Each hook in `api/hooks/` validates with Zod:

```typescript
// frontend/src/api/hooks/useManageToken.ts
function manageTokenQuery(manageId: string, params?: UseManageTokenParams) {
  const path = managePath(manageId) + buildSearch(params)   // "/m/...?cursor=...&limit=..."
  return queryOptions({
    queryKey: [
      ...manageQueryKey(manageId),       // useDeleteToken drops all that begin like this
      params?.cursor ?? null,
      params?.limit ?? null,
    ],
    queryFn: () => apiGet(path, manageResponseSchema),
    enabled: manageId.length > 0,
    ...QUERY_STRATEGIES.frequent,        // asks again every 30 seconds
  })
}

export function useManageToken(manageId: string, params?: UseManageTokenParams) {
  return useQuery(manageTokenQuery(manageId, params))
}
```

The Zod schema is the source of truth for the response shape. `apiGet` in `api/client.ts` parses every response with it. If the backend drifts, `apiGet` throws an `ApiError` with the code `PARSE_ERROR`, and the manage page says `CANNOT READ ARCHIVE` instead of showing half a dossier — much better than silent type mismatches.

**An error has two readers.** `ApiError` in `core/api/errors.ts` keeps their texts apart. `message` is for whoever opens the console: "Request failed with status code 502", or which field did not fit the schema. `query.config.ts` logs every error there. The visitor gets `getUserMessage()`, which returns what the backend has said, because that names the reason: "Rate limit exceeded. Retry after 1800 seconds." If the answer did not come from the backend, or there was none, a text from `USER_FACING_COPY` takes its place.

**Form state on the landing page** is one `useState` object, `FormState` in `pages/landing/form-state.ts`. There's no `react-hook-form`. The object keeps everything that was typed, also for another type or channel, in case the visitor goes back to it. `buildPayload` picks what belongs to the chosen ones, and `validateForm` checks the result with `createTokenRequestSchema`, the schema that also gives the request its TypeScript type. The schema catches most of what the backend would refuse, down to the settings of a type: a redirect needs an `http` or `https` address, an `.env` file at least one kind of bait. The backend checks everything again, and it knows more. It asks whether the host of a webhook has a public address, and it reads an address by the rules of Go, which are not quite those of a browser: `https://example.com/100%off` is fine for `new URL()`, but `url.Parse` wants a code like `%25` there. `refusalOf` puts its messages under the fields they belong to, and a refusal that belongs to no field appears above the button. Beginner-readable.

**The artifact reveal** after `useCreateToken` mutates is conditional rendering on the artifact `kind`:

- `kind: "url"` → render `<CopyField>` with the URL, and a second one with the destination for `slowredirect`
- `kind: "file"` → render a base64 → Blob download link
- `kind: "text"` → render the content in a `<pre>` plus a download link
- `kind: "connection_string"` → render `<CopyField>` with the connection string

**The manage page** is a single TanStack Query reading the paginated event feed. Pagination is cursor-based — the response includes `page.next_cursor` and `page.has_more`. The cursor is the time and the ID of the last event on the page, such as `1767139200123456-42` (`cursor.go` in `backend/internal/event/`), and the "Load older events" button runs the same query for the events before it. Each event row renders source IP, GeoIP (city, region, country), ASN, user agent, referer, timestamps, and `notify_status` as a coloured badge. Whatever the event has in `extra` can be unfolded below. The strip at the bottom credits every source that the events on the page have in `geo.source`. `GEO_CREDIT` in `pages/manage/copy.ts` has the words and the link that DB-IP and MaxMind each ask for.

`triggers` is the larger of two numbers: the token's own counter and the events that are still there. The counter keeps growing while the retention loop deletes events, and it also counts a hit whose event Postgres has refused, so the events alone would make a busy token look calmer than it was. The headline says that the trap was tripped if the number is above zero. The delete section is there only if the response says `can_delete`.

The error page appears only if there is nothing to show yet. Its headline comes from the code of the error (`ERROR_HEADLINE` in `pages/manage/copy.ts`), so a rate limit doesn't look like an outage. An outage is tried four times before that, which can take a minute, and in the meantime the page says what it is waiting for. When a later refresh fails, TanStack Query still has the last answer, so the page leaves the events on the screen and the failure becomes a toast. The exception is a 404: then somebody has deleted the token, and the page says so.

Turning the page follows the same rule. The buttons for older events and for the way back don't move the cursor themselves. They call `useLoadManagePage`, which puts the other page into the query cache, and the cursor moves only once it is there. Until then, and also if the request fails, you keep the events you were looking at. The hook is a mutation although it changes nothing on the server, because a mutation does what a button needs: it starts on a click, it says whether it is still running, its failure becomes a toast in `query.config.ts`, and a late answer is ignored if you have clicked something else in the meantime.

**What comes over the network can fail to come,** and that includes our own code. `core/app/routers.tsx` loads each page with `lazy()`, and one `errorElement` around all routes catches a file that does not arrive as well as a page that throws. It is `PageError` in `core/app/shell.tsx`, which looks like the rest of the site and has a button that loads everything again. The script of Turnstile comes from Cloudflare and is a favourite of ad blockers. `loadTurnstileScript` in `core/turnstile/index.tsx` remembers one promise, so two widgets don't load it twice. It forgets that promise after a failure, and only so can the button in the form try again.

**The fonts** come with the site. `frontend/public/fonts/` has the files that [Departure Mono](https://github.com/rektdeckard/departure-mono), [Space Grotesk](https://github.com/floriankarsten/space-grotesk) and [Archivo Black](https://github.com/Omnibus-Type/ArchivoBlack) publish, unchanged and with their licenses, and `styles/_font-faces.scss` declares them. Loaded from a font service instead, they would tell that service the address of your canary server on every visit, and they would be missing on a network without internet access. nginx lets browsers keep a font for a year, so a new version needs a new file name. `styles/fonts.test.ts` compiles all stylesheets and checks that the first choice of every `font-family` is a font we ship. A name that nobody delivers causes no error anywhere: the browser just takes the next one in the list.

---

## Tests

The test stack is opinionated:

- **`stretchr/testify`** for assertions.
- **`miniredis/v2`** for in-memory Redis. Every test that touches Redis spins up a fresh miniredis on a random port — no shared state across tests. `testredis.Start` connects it to the client that `core.NewRedis` makes, and can freeze it: then it still takes commands and answers none.
- **`testcontainers-go` + `modules/postgres`** for Postgres integration tests. Tests that need a real Postgres get a real Postgres in Docker. `testutil.NewTestDB` starts a container, runs the migrations, and removes the container after the test. These files have the build tag `integration`, so a plain `go test` leaves them out. `testutil.SilentPostgres` is the opposite: a port that takes connections and never says a word. It needs no Docker and shows what happens when the database hangs.
- **`testing/synctest`** wherever time matters: the time limits of the alerts and the MySQL logins, the rate limits, the loops. The clock in there is not real. It jumps ahead whenever all goroutines are waiting, so the test of the GeoIP update loop can let a month go by in no time, and no test depends on how fast the machine is. The downloads of that loop come from a stand-in for the HTTP transport, and `mmdb_test.go` makes the tiny databases it delivers. `cmd/canary/main_test.go` uses such a stand-in to check that `startGeoIP` really starts the downloads, and with the account from the settings.
- **A `testdata/` directory** next to the code for fixture files, such as MaxMind's small test database in `backend/internal/geoip/testdata/`. Go tools skip directories with that name.

Each generator package has a unit test (`generator_test.go`) for what its `Generate` and `Trigger` return. The MySQL package has the most thorough protocol tests — `protocol_test.go` builds packets from spec values and reads them back field by field.

`cmd/canary/integration_test.go` puts the service together with the functions `run` uses (`startGeoIP`, `newWebhookSender`, `buildEventStack`, `buildHTTPDeps`, `mountRouter`) and then behaves like an attacker: forged forwarding headers, bytes Postgres refuses, unexpected methods and paths, requests of extreme length, a changing User-Agent. Each test looks at what ended up in the database and what was sent to a stub of the Telegram API.

`cmd/canary/e2e_test.go` runs on the same stack and covers every token type once. It mints a token, takes the URL or the login out of the artifact as its finder would, uses it, and checks that the alert arrived and that the manage page shows the hit. That's the test you run to catch routing/middleware integration bugs. Because both files get their router from `mountRouter`, a route or a middleware that is missing in the shipped program is missing in the tests as well.

`internal/config/deployment_test.go` keeps the settings honest. It compares `.env.example`, the Compose files, the README and these documents (up to this one; the next proposes settings of its own) with the names the code reads, so a renamed or invented setting fails there. A few more tests hold two files together that nothing else connects: `nginx_test.go` reads the log format and the policy of the pages from the configuration of nginx, `ports_test.go` runs `scripts/randomize-ports.sh` on a copy of the Compose files, and `registry_test.go` compares the file names in the form with those the generators give.

The frontend has a Vitest suite next to the code it covers. It renders the pages in happy-dom and answers the API calls with canned responses. `just test` runs it together with the backend's unit tests; `just be-test-int` adds the tests that need Docker.

---

## Where to Look First When Debugging

A short cheat-sheet:

| Symptom | First file |
|---------|------------|
| Token creation 400s with a strange message | `backend/internal/token/dto.go` (validator tags). If it is about the webhook URL: `validateURL` in `backend/internal/notify/webhook/sender.go` |
| A trigger URL answers with the 1x1 GIF and records nothing | The backend did not find the token, or its generator failed. Check logs for `trigger lookup failed` and `trigger generator failed`. For a `mysql` token this is normal: it only reacts to a MySQL login. |
| Trigger fires but no event in DB | `not stored yet` in the log means that Postgres doesn't answer and the event will follow. `record event failed` means that Postgres has refused it, see `event/repository.go::Insert`. `lost, nothing but this line is left of it` means that the backend stopped, or had 512 writes waiting, before Postgres was back. |
| Event in DB but `notify_status = pending` forever | The backend stopped before it delivered the alert, or it could not store the result. Check logs for `notify: status writeback failed`, `notify: too much was dropped` and `lost, nothing but this line is left of it`. |
| The API answers 503 with `SERVICE_UNAVAILABLE` | Postgres doesn't answer. The log has the query and the reason. If Postgres seems to be up, look for a lock: `SELECT * FROM pg_stat_activity WHERE wait_event_type = 'Lock'`. |
| Event in DB but `notify_status = failed` | Check logs for `notify: send failed`, which has the reason, or `notify: queue full or closed`. Webhook URL bad? Telegram chat ID wrong? |
| Event in DB but `notify_status = muted` | The token is disabled. `POST /api/admin/tokens/{id}/enable` turns its alerts back on. |
| `/readyz` answers 503 | The answer names the dependency that failed. The log has the reason, in one line per outage: `not ready, a dependency does not answer`. Anybody can ask for `/readyz`, so the reason is not in the answer. |
| Country, city or ASN is empty on every event | Look for `geoip download failed` or `geoip directory unusable` in the log, which come with the reason. `geoip database opened` names the files that are there. All of them come from `backend/internal/geoip/`. Private addresses never have a location. |
| Trigger response is the wrong content type | Generator's `Trigger` function — every type sets `ContentType` differently. |
| Manage page says `ARCHIVE IS OFFLINE` or `ARCHIVE FAILED` | Postgres could not be read. Check logs for `manage: get by link id` and `manage: read events`. If the number above the headline is 502, nginx did not reach the backend at all. |
| Manage page says `CANNOT READ ARCHIVE` | The answer does not fit the schemas in `frontend/src/api/types/`. The browser's console names the field. |
| The page stays empty or a script does not run | The console says `Refused to` or `violates the following Content Security Policy directive`: something is loaded that the policy in `infra/nginx/prod.nginx` does not allow. |
| Manage page shows 0 events but they're in the DB | Cursor pagination bug. Check `ParseCursor` in `event/cursor.go` and the `WHERE (triggered_at, id) < cursor` in `event/repository.go::ListByToken`. |
| `RealIP` middleware returns the proxy IP | `TRUSTED_PROXY_CIDRS` env var isn't set or is wrong. If the proxy sits in front of nginx, nginx has to know it too: see `configs` in `cloudflared.compose.yml`. |
| PDF token won't open in Acrobat | Did the template change without re-running `cmd/buildpdftemplate`? Check `Generate`'s byte-length and contains-URL assertions. |
| DOCX opens but doesn't fire | Unzip it and look for the trigger URL in `word/footer2.xml` and `word/_rels/footer2.xml.rels`. If it is there, the reader does not load linked images, or asks first. |
| Nothing can connect to the MySQL decoy | `MYSQL_FAKE_ENABLED`, then `MYSQL_BIND_ADDR` and `MYSQL_HOST_PORT` in `.env`. By default it is off, and published on `127.0.0.1` only. |
| The backend stops right after the start | The last line of its log says why. `validate config` names the settings that can't work. `mysql: listen on` means that the port of the MySQL decoy is taken, or that `MYSQL_FAKE_ADDR` is not an address of this machine. |

The next document, [04 - Challenges](04-CHALLENGES.md), proposes extensions you can build on top of this codebase.
