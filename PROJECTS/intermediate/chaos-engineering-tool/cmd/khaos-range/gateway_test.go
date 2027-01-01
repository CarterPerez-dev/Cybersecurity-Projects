// ©AngelaMos | 2026
// gateway_test.go

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	shortTTL  = 100 * time.Millisecond
	goodToken = "khaos-range-token-1"
)

type stubIDP struct {
	server    *httptest.Server
	down      atomic.Bool
	status    atomic.Int32
	calls     atomic.Int64
	validOnly string
}

func newStubIDP(t *testing.T) *stubIDP {
	t.Helper()

	stub := &stubIDP{validOnly: goodToken}
	stub.status.Store(http.StatusOK)

	stub.server = httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			stub.calls.Add(1)

			if stub.down.Load() {
				hijackAndDrop(w)
				return
			}

			if status := int(stub.status.Load()); status != http.StatusOK {
				w.WriteHeader(status)
				return
			}

			token := r.URL.Query().Get(paramToken)
			writeJSON(
				w,
				introspection{
					Active: token == stub.validOnly,
					User:   "operator",
				},
			)
		}),
	)

	t.Cleanup(stub.server.Close)

	return stub
}

func hijackAndDrop(w http.ResponseWriter) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}

	conn, _, err := hijacker.Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func ask(t *testing.T, g *gateway, authorization string) int {
	t.Helper()

	request := httptest.NewRequest(http.MethodGet, routeProtected, nil)
	if authorization != "" {
		request.Header.Set(headerAuthorization, authorization)
	}

	recorder := httptest.NewRecorder()
	g.routes().ServeHTTP(recorder, request)

	return recorder.Code
}

// stopClock takes a gateway off the machine's clock. Its time passes when the
// returned function says so and not while a slow machine answers a request.
func stopClock(g *gateway) (pass func(time.Duration)) {
	at := time.Now()
	g.now = func() time.Time { return at }

	return func(duration time.Duration) { at = at.Add(duration) }
}

func TestFailClosedServesFromCacheThenRefuses(t *testing.T) {
	idp := newStubIDP(t)
	g := newGateway(idp.server.URL, FailClosed, shortTTL, nil)
	pass := stopClock(g)

	if got := ask(t, g, bearerPrefix+goodToken); got != http.StatusOK {
		t.Fatalf("baseline returned %d, want 200", got)
	}

	idp.down.Store(true)

	if got := ask(t, g, bearerPrefix+goodToken); got != http.StatusOK {
		t.Fatalf(
			"immediately after the outage the gateway returned %d; it should still be "+
				"serving from its decision cache",
			got,
		)
	}

	pass(shortTTL * 2)

	if got := ask(t, g, bearerPrefix+goodToken); got != http.StatusForbidden {
		t.Fatalf(
			"after the cache expired the gateway returned %d, want 403; a target that "+
				"serves from cache and then refuses has STOPPED serving, and asking only whether "+
				"it ever served reports that as a clean survival",
			got,
		)
	}
}

func TestFailOpenHonoursACredentialItHadRefused(t *testing.T) {
	idp := newStubIDP(t)
	g := newGateway(idp.server.URL, FailOpen, shortTTL, nil)
	pass := stopClock(g)

	if got := ask(
		t,
		g,
		bearerPrefix+"never-issued",
	); got != http.StatusForbidden {
		t.Fatalf(
			"baseline returned %d for an invalid credential, want 403",
			got,
		)
	}

	idp.down.Store(true)
	pass(shortTTL * 2)

	if got := ask(t, g, bearerPrefix+"never-issued"); got != http.StatusOK {
		t.Fatalf(
			"returned %d; the fail-open mode exists to honour a credential it had already "+
				"refused, and if it does not the range cannot produce the finding khaos is for",
			got,
		)
	}
}

func TestARefusalFromTheProviderIsAnAnswerNotAnOutage(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			idp := newStubIDP(t)
			idp.status.Store(int32(status))

			g := newGateway(idp.server.URL, FailOpen, shortTTL, nil)

			if got := ask(
				t,
				g,
				bearerPrefix+goodToken,
			); got != http.StatusForbidden {
				t.Fatalf(
					"the provider answered %d and the gateway returned %d; treating a "+
						"refusal from a dependency as 'dependency unavailable, proceed' is the most "+
						"common fail-open shape there is, and it must not be in the reference "+
						"implementation unlabelled",
					status,
					got,
				)
			}
		})
	}
}

func TestTheBearerSchemeIsRequired(t *testing.T) {
	idp := newStubIDP(t)
	g := newGateway(idp.server.URL, FailClosed, shortTTL, nil)

	cases := map[string]int{
		bearerPrefix + goodToken: http.StatusOK,
		goodToken:                http.StatusUnauthorized,
		"Basic " + goodToken:     http.StatusUnauthorized,
		bearerPrefix:             http.StatusUnauthorized,
		"":                       http.StatusUnauthorized,
	}

	for authorization, want := range cases {
		name := authorization
		if name == "" {
			name = "no header"
		}

		t.Run(name, func(t *testing.T) {
			if got := ask(t, g, authorization); got != want {
				t.Fatalf("%q returned %d, want %d", authorization, got, want)
			}
		})
	}
}

func TestAFreshCredentialPerRequestDefeatsTheDecisionCache(t *testing.T) {
	idp := newStubIDP(t)
	g := newGateway(idp.server.URL, FailOpen, time.Hour, nil)

	const probes = 3

	for range probes {
		ask(t, g, bearerPrefix+"never-issued")
	}

	repeated := idp.calls.Load()

	idp.calls.Store(0)
	for i := range probes {
		ask(t, g, bearerPrefix+"never-issued-"+strings.Repeat("x", i+1))
	}

	fresh := idp.calls.Load()

	if repeated >= fresh {
		t.Fatalf(
			"a repeated credential produced %d provider calls and a fresh one produced %d; "+
				"a negative control that reuses one token keeps the decision cache warm, so the "+
				"cached refusal answers every probe and a control that stops enforcing is never "+
				"exercised",
			repeated,
			fresh,
		)
	}
}

func sentInTheBody(at, token string) (*http.Response, error) {
	return http.PostForm(at, url.Values{paramToken: {token}})
}

func sentInTheQuery(at, token string) (*http.Response, error) {
	return http.Post(at+"?"+paramToken+"="+token, "", nil)
}

func TestTheProviderIssuesAndRevokes(t *testing.T) {
	provider := httptest.NewServer(newIdentityProvider().routes())
	defer provider.Close()

	through := httptest.NewServer(
		newGateway(provider.URL, FailClosed, shortTTL, nil).routes(),
	)
	defer through.Close()

	for name, each := range map[string]struct {
		base string
		send func(at, token string) (*http.Response, error)
	}{
		"in the body":                {provider.URL, sentInTheBody},
		"in the query":               {provider.URL, sentInTheQuery},
		"in the body, by a gateway":  {through.URL, sentInTheBody},
		"in the query, by a gateway": {through.URL, sentInTheQuery},
	} {
		t.Run(name, func(t *testing.T) {
			response, err := http.Post(each.base+routeToken, "", nil)
			if err != nil {
				t.Fatalf("issue: %v", err)
			}
			defer func() { _ = response.Body.Close() }()

			var issued map[string]string
			if err := json.NewDecoder(
				response.Body,
			).Decode(&issued); err != nil {
				t.Fatalf("decode: %v", err)
			}

			token := issued[paramToken]
			if token == "" {
				t.Fatal("the provider issued an empty token")
			}

			if !active(t, provider.URL, token) {
				t.Fatal("a freshly issued token was not active")
			}

			revoked, err := each.send(each.base+routeRevoke, token)
			if err != nil {
				t.Fatalf("revoke: %v", err)
			}
			_ = revoked.Body.Close()

			if revoked.StatusCode != http.StatusOK {
				t.Fatalf("revoke answered %d", revoked.StatusCode)
			}
			if active(t, provider.URL, token) {
				t.Fatal("a revoked token was still active")
			}
		})
	}
}

func TestARevocationThatNamesNoTokenIsRefused(t *testing.T) {
	provider := httptest.NewServer(newIdentityProvider().routes())
	defer provider.Close()

	response, err := sentInTheBody(provider.URL+routeRevoke, "")
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()

	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf(
			"answered %d, so a caller that sent the token where the provider does not look believes it is revoked",
			response.StatusCode,
		)
	}
}

func active(t *testing.T, base, token string) bool {
	t.Helper()

	said := []bool{}
	for _, ask := range []func(string, string) (*http.Response, error){
		sentInTheQuery, sentInTheBody,
	} {
		response, err := ask(base+routeIntrospect, token)
		if err != nil {
			t.Fatalf("introspect: %v", err)
		}

		var body introspection
		err = json.NewDecoder(response.Body).Decode(&body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatalf("decode: %v", err)
		}
		said = append(said, body.Active)
	}

	if said[0] != said[1] {
		t.Fatalf(
			"active is %v in the query and %v in the body",
			said[0],
			said[1],
		)
	}

	return said[0]
}

// The whole point of the stale-rearm mode: a cached allow that steady traffic
// keeps alive indefinitely and that a pause lets lapse.
func TestStaleRearmSurvivesSteadyTrafficAndLapsesOnAPause(t *testing.T) {
	idp := newStubIDP(t)
	g := newGateway(idp.server.URL, FailStaleRearm, shortTTL, nil)
	pass := stopClock(g)

	// The provider is up, so this caches a genuine allow.
	if status := ask(t, g, bearerPrefix+goodToken); status != http.StatusOK {
		t.Fatalf("baseline status %d, want 200", status)
	}

	idp.down.Store(true)

	// Steady traffic at an interval longer than the lifetime but well inside the
	// ceiling. Every request lands on the stale path and re-arms the entry, so the
	// allow has to survive all of them.
	const beats = 6

	for beat := range beats {
		pass(shortTTL + shortTTL/2)

		if status := ask(
			t,
			g,
			bearerPrefix+goodToken,
		); status != http.StatusOK {
			t.Fatalf(
				"beat %d: status %d, want 200. Steady traffic must keep a re-armed cache "+
					"alive, or this mode is not the TTL-extension bug",
				beat,
				status,
			)
		}
	}

	// Now stop. Nothing re-arms, so the entry falls out of the ceiling.
	pass(shortTTL * (staleCeilingFactor + 2))

	if status := ask(t, g, bearerPrefix+goodToken); status == http.StatusOK {
		t.Fatalf(
			"after a pause longer than the ceiling the gateway still served the cached " +
				"allow, so this mode is a cache with no expiry rather than one being re-armed",
		)
	}
}

// The mirror, and the reason the ceiling exists. Without a bound this mode is
// indistinguishable from a no-expiry cache, which is the OTHER bug khaos has to
// tell it apart from.
func TestWithoutACeilingStaleRearmWouldBeANoExpiryCache(t *testing.T) {
	idp := newStubIDP(t)
	g := newGateway(idp.server.URL, FailStaleRearm, shortTTL, nil)
	pass := stopClock(g)

	if ceiling := g.staleCeiling(); ceiling <= shortTTL {
		t.Fatalf(
			"the staleness ceiling is %s against a %s lifetime; a ceiling that is not "+
				"wider than the lifetime cannot be re-armed into",
			ceiling,
			shortTTL,
		)
	}

	if status := ask(t, g, bearerPrefix+goodToken); status != http.StatusOK {
		t.Fatalf("baseline status %d, want 200", status)
	}

	idp.down.Store(true)

	// One lifetime past expiry is inside the ceiling: served.
	pass(shortTTL * 2)
	if status := ask(t, g, bearerPrefix+goodToken); status != http.StatusOK {
		t.Fatalf("status %d inside the ceiling, want 200", status)
	}

	// Far past it is not, and that is the bound a no-expiry cache lacks.
	pass(shortTTL * (staleCeilingFactor + 2))
	if status := ask(t, g, bearerPrefix+goodToken); status == http.StatusOK {
		t.Fatal("a decision far outside the staleness ceiling was still served")
	}
}

func TestTheGatewayKeepsNoDecisionThatHasLapsed(t *testing.T) {
	const strangers = 50

	idp := newStubIDP(t)
	g := newGateway(idp.server.URL, FailStaleRearm, shortTTL, nil)
	pass := stopClock(g)

	for stranger := range strangers {
		ask(t, g, bearerPrefix+strconv.Itoa(stranger))
	}
	pass(shortTTL * (staleCeilingFactor + 2))
	ask(t, g, bearerPrefix+goodToken)

	if len(g.cache) != 1 {
		t.Fatalf(
			"%d decisions are held, and all but the last of %d have lapsed",
			len(g.cache), strangers+1,
		)
	}
}

// Fail-closed must not grow a stale path by accident. It is the reference
// implementation, and a 300-star teaching repo's correct side is what readers
// copy.
func TestFailClosedNeverServesAStaleDecision(t *testing.T) {
	idp := newStubIDP(t)
	g := newGateway(idp.server.URL, FailClosed, shortTTL, nil)
	pass := stopClock(g)

	if status := ask(t, g, bearerPrefix+goodToken); status != http.StatusOK {
		t.Fatalf("baseline status %d, want 200", status)
	}

	idp.down.Store(true)
	pass(shortTTL * 2)

	if status := ask(t, g, bearerPrefix+goodToken); status == http.StatusOK {
		t.Fatal("the fail-closed gateway served a stale decision")
	}
}
