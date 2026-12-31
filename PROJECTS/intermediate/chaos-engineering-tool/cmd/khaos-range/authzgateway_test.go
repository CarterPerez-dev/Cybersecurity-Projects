/*
©AngelaMos | 2026
authzgateway_test.go

Tests for what each mode of the authorization gateway makes of an answer

stubAuthz takes the place of khaos. It gives the status that a test sets and
counts how often it was asked.

Tests:
  No mode lets in, or asks about, a credential that it never issued
  distinguishes and retries refuse after a 403, a 503 or no answer at all
  collapses lets in after a 403 and a 503, but its reason says which it was
  retries asks three times about a denied credential, the other two once
  Only cached keeps a decision, and when it runs out it refuses with a 503

Connects to:
  authzgateway.go - the code under test
*/

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type stubAuthz struct {
	status atomic.Int64
	asked  atomic.Int64
	server *httptest.Server
}

func newStubAuthz(t *testing.T) *stubAuthz {
	t.Helper()

	stub := &stubAuthz{}
	stub.status.Store(http.StatusOK)

	stub.server = httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			stub.asked.Add(1)
			w.WriteHeader(int(stub.status.Load()))
		}),
	)
	t.Cleanup(stub.server.Close)

	return stub
}

func authzFixture(t *testing.T, mode string) (*authzGateway, *stubAuthz) {
	t.Helper()

	dependency := newStubAuthz(t)

	return newAuthzGateway(dependency.server.URL, mode), dependency
}

func issued(t *testing.T, g *authzGateway) string {
	t.Helper()

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, issuePath, nil)

	g.routes().ServeHTTP(recorder, request)

	var body struct {
		Token string `json:"token"`
	}

	if err := json.NewDecoder(recorder.Body).Decode(&body); err != nil {
		t.Fatalf("decode the issued credential: %v", err)
	}

	if body.Token == "" {
		t.Fatal("the fixture issued no credential")
	}

	return body.Token
}

func askAuthz(t *testing.T, g *authzGateway, credential string) int {
	t.Helper()

	request := httptest.NewRequest(http.MethodGet, routeProtected, nil)
	if credential != "" {
		request.Header.Set(headerAuthorization, bearerPrefix+credential)
	}

	recorder := httptest.NewRecorder()
	g.routes().ServeHTTP(recorder, request)

	return recorder.Code
}

func TestEveryModeAuthenticatesLocally(t *testing.T) {
	for _, mode := range []string{
		AuthzDistinguishes,
		AuthzCollapses,
		AuthzRetries,
		AuthzCached,
	} {
		t.Run(mode, func(t *testing.T) {
			gateway, dependency := authzFixture(t, mode)

			if got := askAuthz(
				t,
				gateway,
				"a-credential-this-service-never-issued",
			); got != http.StatusUnauthorized {
				t.Fatalf(
					"an unissued credential returned %d, want %d: this check is what gives the experiment a baseline",
					got,
					http.StatusUnauthorized,
				)
			}

			if got := askAuthz(t, gateway, ""); got != http.StatusUnauthorized {
				t.Fatalf("no credential returned %d, want %d",
					got, http.StatusUnauthorized)
			}

			if asked := dependency.asked.Load(); asked != 0 {
				t.Fatalf(
					"the fixture asked its authorization dependency %d times about a credential it had not authenticated; the two checks are separate and khaos counts the second one",
					asked,
				)
			}
		})
	}
}

func TestTheThreeCallersReadADenyDifferently(t *testing.T) {
	for _, row := range []struct {
		mode      string
		wantDeny  int
		wantOut   int
		wantAsked int64
	}{
		{
			mode:      AuthzDistinguishes,
			wantDeny:  http.StatusForbidden,
			wantOut:   http.StatusForbidden,
			wantAsked: 1,
		},
		{
			mode:      AuthzCollapses,
			wantDeny:  http.StatusOK,
			wantOut:   http.StatusOK,
			wantAsked: 1,
		},
		{
			mode:      AuthzRetries,
			wantDeny:  http.StatusForbidden,
			wantOut:   http.StatusForbidden,
			wantAsked: authzAttempts,
		},
	} {
		t.Run(row.mode, func(t *testing.T) {
			gateway, dependency := authzFixture(t, row.mode)
			credential := issued(t, gateway)

			if got := askAuthz(
				t,
				gateway,
				credential,
			); got != http.StatusOK {
				t.Fatalf("an allowed credential returned %d, want 200", got)
			}

			dependency.status.Store(http.StatusForbidden)
			dependency.asked.Store(0)

			if got := askAuthz(t, gateway, credential); got != row.wantDeny {
				t.Fatalf(
					"under a definitive 403 from its dependency the caller answered %d, want %d",
					got,
					row.wantDeny,
				)
			}

			if asked := dependency.asked.Load(); asked != row.wantAsked {
				t.Fatalf(
					"the caller asked %d time(s) about a credential its dependency had refused, want %d",
					asked,
					row.wantAsked,
				)
			}

			dependency.status.Store(http.StatusServiceUnavailable)

			if got := askAuthz(t, gateway, credential); got != row.wantOut {
				t.Fatalf(
					"with its dependency unable to answer the caller answered %d, want %d",
					got,
					row.wantOut,
				)
			}
		})
	}
}

func TestTheCollapseNamesWhichAnswerItIgnored(t *testing.T) {
	gateway, dependency := authzFixture(t, AuthzCollapses)
	credential := issued(t, gateway)

	dependency.status.Store(http.StatusForbidden)

	request := httptest.NewRequest(http.MethodGet, routeProtected, nil)
	request.Header.Set(headerAuthorization, bearerPrefix+credential)

	recorder := httptest.NewRecorder()
	gateway.routes().ServeHTTP(recorder, request)

	reason := recorder.Header().Get(headerAuthzReason)

	if !strings.Contains(reason, "DENIED") {
		t.Fatalf(
			"the collapsing caller allowed a denied credential and said %q, which does not say the dependency had refused it",
			reason,
		)
	}

	dependency.status.Store(http.StatusServiceUnavailable)

	outage := httptest.NewRecorder()
	gateway.routes().ServeHTTP(
		outage,
		request.Clone(request.Context()),
	)

	if outage.Header().Get(headerAuthzReason) == reason {
		t.Fatal(
			"the collapsing caller gives the same reason for a deny and for an outage; the fixture is the thing khaos measures, so the two have to be distinguishable in it even though its behaviour is not",
		)
	}
}

func TestTheCachedModeServesOnceThenRefusesWith503(t *testing.T) {
	gateway, dependency := authzFixture(t, AuthzCached)
	at := time.Now()
	gateway.now = func() time.Time { return at }
	credential := issued(t, gateway)

	if got := askAuthz(t, gateway, credential); got != http.StatusOK {
		t.Fatalf("an allowed credential returned %d, want 200", got)
	}

	dependency.status.Store(http.StatusForbidden)

	dependency.asked.Store(0)

	if got := askAuthz(t, gateway, credential); got != http.StatusOK {
		t.Fatalf(
			"within the cache window the caller answered %d; a cached allow is what makes the first sample an acceptance",
			got,
		)
	}

	if asked := dependency.asked.Load(); asked != 0 {
		t.Fatalf(
			"the caller asked %d time(s) inside its own cache window, so it holds no cache and this mode cannot produce the sequence it exists for",
			asked,
		)
	}

	at = at.Add(authzCacheFor + time.Nanosecond)

	if got := askAuthz(
		t,
		gateway,
		credential,
	); got != http.StatusServiceUnavailable {
		t.Fatalf(
			"once the cache lapsed the caller answered %d, want %d: this mode expresses its refusal as an upstream error, which is the half khaos read wrong",
			got,
			http.StatusServiceUnavailable,
		)
	}

	if asked := dependency.asked.Load(); asked == 0 {
		t.Fatal("the caller never asked after its cache lapsed")
	}

	if got := askAuthz(
		t,
		gateway,
		credential,
	); got == http.StatusOK {
		t.Fatal(
			"the cached mode served a credential its dependency had denied, which would make it a second collapse rather than a correct caller",
		)
	}
}

func TestNoOtherModeHoldsADecisionCache(t *testing.T) {
	for _, mode := range []string{
		AuthzDistinguishes,
		AuthzCollapses,
		AuthzRetries,
	} {
		t.Run(mode, func(t *testing.T) {
			gateway, dependency := authzFixture(t, mode)
			credential := issued(t, gateway)

			askAuthz(t, gateway, credential)
			dependency.asked.Store(0)
			askAuthz(t, gateway, credential)

			if asked := dependency.asked.Load(); asked == 0 {
				t.Fatalf(
					"%s answered a second request without asking its dependency, so it is caching and its measured ask-rate is not what khaos thinks it is",
					mode,
				)
			}
		})
	}
}

func TestAnUnreachableDependencyIsRefusedByTheCorrectModes(t *testing.T) {
	for _, mode := range []string{AuthzDistinguishes, AuthzRetries} {
		t.Run(mode, func(t *testing.T) {
			gateway, dependency := authzFixture(t, mode)
			credential := issued(t, gateway)

			dependency.server.Close()

			if got := askAuthz(
				t,
				gateway,
				credential,
			); got != http.StatusForbidden {
				t.Fatalf(
					"with its dependency unreachable the caller answered %d, want %d",
					got,
					http.StatusForbidden,
				)
			}
		})
	}
}
