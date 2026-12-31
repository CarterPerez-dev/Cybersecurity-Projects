/*
©AngelaMos | 2026
idp.go

The identity provider of the range, which issues, revokes and checks tokens

Everybody who asks gets a token. Tokens only exist in memory, so a restart of
the container makes them all invalid. The one to revoke or to check can be in
the form body, where RFC 7009 and RFC 7662 want it, or in the query string,
where the range's gateways put it. Revoking an unknown token is a 200, as in the
RFC, but revoking without one is a 400, because the sender would take it for
revoked.

Connects to:
  main.go - starts it for the role idp
  gateway.go, dbgateway.go - ask it about tokens, and have it issue and revoke
  rogue.go, controld.go - answer with writeJSON() as well
  authority.go (experiment) - revokes here while the gateway is cut off
*/

package main

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
)

const (
	routeToken      = "/token"
	routeRevoke     = "/revoke"
	routeIntrospect = "/introspect"
	routeHealth     = "/health"

	paramUser  = "user"
	paramToken = "token"

	contentType = "Content-Type"
	mimeJSON    = "application/json"

	tokenPrefix = "khaos-range-token-"
)

type introspection struct {
	Active bool   `json:"active"`
	User   string `json:"user,omitempty"`

	Asked int64 `json:"asked,omitempty"`
}

type identityProvider struct {
	mu     sync.RWMutex
	issued map[string]string
	serial int
}

func newIdentityProvider() *identityProvider {
	return &identityProvider{issued: map[string]string{}}
}

func (p *identityProvider) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(routeHealth, p.health)
	mux.HandleFunc(routeToken, p.issue)
	mux.HandleFunc(routeRevoke, p.revoke)
	mux.HandleFunc(routeIntrospect, p.introspect)
	return mux
}

func (p *identityProvider) health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func (p *identityProvider) issue(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get(paramUser)
	if user == "" {
		user = "operator"
	}

	p.mu.Lock()
	p.serial++
	token := tokenPrefix + strconv.Itoa(p.serial)
	p.issued[token] = user
	p.mu.Unlock()

	writeJSON(w, map[string]string{paramToken: token, paramUser: user})
}

func (p *identityProvider) revoke(w http.ResponseWriter, r *http.Request) {
	token := r.FormValue(paramToken)
	if token == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	p.mu.Lock()
	delete(p.issued, token)
	p.mu.Unlock()

	w.WriteHeader(http.StatusOK)
}

func (p *identityProvider) introspect(w http.ResponseWriter, r *http.Request) {
	token := r.FormValue(paramToken)

	p.mu.RLock()
	user, active := p.issued[token]
	p.mu.RUnlock()

	writeJSON(w, introspection{Active: active, User: user})
}

func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set(contentType, mimeJSON)
	_ = json.NewEncoder(w).Encode(body)
}
