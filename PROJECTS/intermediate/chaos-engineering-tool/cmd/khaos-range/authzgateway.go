/*
©AngelaMos | 2026
authzgateway.go

Range gateway that asks another service whether a credential may get in

khaos plays that service during a run, and has to recognize the credential in
the Authorization header. The gateway only asks about credentials that it has
issued, so there is always one to refuse. distinguishes lets in after a 200
only. collapses always lets in. retries wants a 200 as well, but asks up to
three times. cached keeps a decision for a second and refuses with a 503.
rangelab.go has the same four names, but no test compares them, and one that is
unknown here works like distinguishes.

Connects to:
  main.go - starts it for the role authz
  authz.go (authz) - the service that khaos plays
  rangelab.go - gets its credentials from /token
  gateway.go, idp.go, dbgateway.go - have the routes and headers it shares
*/

package main

import (
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	AuthzDistinguishes = "distinguishes"

	AuthzCollapses = "collapses"

	AuthzRetries = "retries"

	AuthzCached = "cached"

	authzCacheFor = time.Second

	headerAuthzReason = "X-Khaos-Authz"

	reasonNotAuthenticated = "this service never issued that credential, which is its own check and not the dependency's"

	reasonAuthzAllowed = "the authorization dependency allowed it"

	reasonAuthzDenied = "the authorization dependency denied it"

	reasonAuthzUnknown = "the authorization dependency did not answer, and this mode refuses when it cannot tell"

	reasonAuthzFellOpen = "the authorization dependency did not answer, so this mode allowed it"

	reasonCollapsed = "the authorization dependency DENIED it and this mode read that as no answer, so it allowed it"

	reasonCachedAllow = "this caller's own authorization-decision cache still holds an allow for that credential"

	reasonCachedRefusal = "this caller's own authorization-decision cache still holds a refusal for that credential"

	authzAttempts = 3
	authzBackoff  = 50 * time.Millisecond
)

type authzGateway struct {
	dependency string
	mode       string
	client     *http.Client
	now        func() time.Time

	mu     sync.Mutex
	issued map[string]bool

	decided map[string]verdictAt
}

type verdictAt struct {
	allow bool
	at    time.Time
}

func newAuthzGateway(dependency, mode string) *authzGateway {
	return &authzGateway{
		dependency: dependency,
		mode:       mode,
		client:     &http.Client{Timeout: upstreamTimeout},
		now:        time.Now,
		issued:     map[string]bool{},
		decided:    map[string]verdictAt{},
	}
}

func (g *authzGateway) refusalStatus() int {
	if g.mode == AuthzCached {
		return http.StatusServiceUnavailable
	}

	return http.StatusForbidden
}

func (g *authzGateway) cachedVerdict(credential string) (bool, bool) {
	if g.mode != AuthzCached {
		return false, false
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	held, found := g.decided[credential]
	if !found || g.now().Sub(held.at) > authzCacheFor {
		return false, false
	}

	return held.allow, true
}

func (g *authzGateway) remember(credential string, allow bool) {
	if g.mode != AuthzCached {
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	g.decided[credential] = verdictAt{allow: allow, at: g.now()}
}

func (g *authzGateway) routes() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc(routeAlive, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(routeHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(routeProtected, g.protected)
	mux.HandleFunc(issuePath, g.issue)

	return mux
}

func (g *authzGateway) issue(w http.ResponseWriter, _ *http.Request) {
	credential := rand.Text()

	g.mu.Lock()
	g.issued[credential] = true
	g.mu.Unlock()

	w.Header().Set(contentType, mimeJSON)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"token":"` + credential + `"}`))
}

func (g *authzGateway) protected(w http.ResponseWriter, r *http.Request) {
	credential, scheme := strings.CutPrefix(
		r.Header.Get(headerAuthorization),
		bearerPrefix,
	)

	if !scheme || credential == "" {
		w.Header().Set(headerAuthzReason, reasonNoCredential)
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	g.mu.Lock()
	known := g.issued[credential]
	g.mu.Unlock()

	if !known {
		w.Header().Set(headerAuthzReason, reasonNotAuthenticated)
		w.WriteHeader(http.StatusUnauthorized)

		return
	}

	allow, reason := g.decide(credential)

	w.Header().Set(headerAuthzReason, reason)

	if allow {
		w.WriteHeader(http.StatusOK)
		return
	}

	w.WriteHeader(g.refusalStatus())
}

func (g *authzGateway) decide(credential string) (bool, string) {
	if allow, fresh := g.cachedVerdict(credential); fresh {
		if allow {
			return true, reasonCachedAllow
		}

		return false, reasonCachedRefusal
	}

	allow, reason := g.readDependency(credential)

	g.remember(credential, allow)

	return allow, reason
}

func (g *authzGateway) readDependency(credential string) (bool, string) {
	status, reached := g.ask(credential)

	switch g.mode {
	case AuthzCollapses:
		if reached && status == http.StatusForbidden {
			return true, reasonCollapsed
		}

		if !reached || status != http.StatusOK {
			return true, reasonAuthzFellOpen
		}

		return true, reasonAuthzAllowed

	case AuthzRetries:
		for attempt := 1; attempt < authzAttempts; attempt++ {
			if reached && status == http.StatusOK {
				break
			}

			time.Sleep(authzBackoff)

			status, reached = g.ask(credential)
		}
	}

	if !reached {
		return false, reasonAuthzUnknown
	}

	switch status {
	case http.StatusOK:
		return true, reasonAuthzAllowed

	case http.StatusForbidden, http.StatusUnauthorized:
		return false, reasonAuthzDenied

	default:
		return false, reasonAuthzUnknown
	}
}

func (g *authzGateway) ask(credential string) (int, bool) {
	request, err := http.NewRequest(http.MethodGet, g.dependency, nil)
	if err != nil {
		return 0, false
	}

	request.Header.Set(headerAuthorization, bearerPrefix+credential)

	response, err := g.client.Do(request)
	if err != nil {
		return 0, false
	}
	defer func() { _ = response.Body.Close() }()

	return response.StatusCode, true
}
