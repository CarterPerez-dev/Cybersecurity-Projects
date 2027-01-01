/*
©AngelaMos | 2026
routes.go

The HTTP routes of the provider

They answer at the root and below the path of the issuer, which is read for each
request, because it may be set later. No trap touches /health, so khaos can tell
a provider that is gone from one that misbehaves. /revoke answers 404 for a
token that was never issued here, although RFC 7009 wants a 200, because nobody
should go on to measure a credential that was never taken away.

Key exports:
  Introspection - What /introspect says about a credential

Connects to:
  provider.go - has the paths, and Listen() serves them
  observe.go - asks them to confirm a trap
  verifier.go (verifier) - fetches the key set and asks about opaque tokens
*/

package idp

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	fieldIssuer        = "issuer"
	fieldJWKSURI       = "jwks_uri"
	fieldTokenEndpoint = "token_endpoint"
	fieldIntrospection = "introspection_endpoint"
	fieldRevocation    = "revocation_endpoint"
	fieldAlgsSupported = "id_token_signing_alg_values_supported"
	fieldToken         = "token"
	fieldSubject       = "sub"

	maxFormBytes = 64 << 10
)

type Introspection struct {
	Active  bool   `json:"active"`
	Subject string `json:"sub,omitempty"`
	Scope   string `json:"scope,omitempty"`
}

func (p *Provider) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(RouteHealth, p.health)
	mux.HandleFunc(RouteDiscovery, p.discovery)
	mux.HandleFunc(RouteJWKS, p.jwks)
	mux.HandleFunc(RouteToken, p.token)
	mux.HandleFunc(RouteIntrospect, p.introspect)
	mux.HandleFunc(RouteRevoke, p.revokeRoute)
	return p.belowIssuer(mux)
}

func (p *Provider) belowIssuer(routes http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := p.issuerPath()
		if strings.HasPrefix(r.URL.Path, path+"/") {
			http.StripPrefix(path, routes).ServeHTTP(w, r)
			return
		}
		routes.ServeHTTP(w, r)
	})
}

func (p *Provider) issuerPath() string {
	base, err := url.Parse(p.base())
	if err != nil {
		return ""
	}

	return base.Path
}

func (p *Provider) base() string {
	return strings.TrimSuffix(p.Issuer(), "/")
}

func (p *Provider) health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	base := p.base()

	writeJSON(w, http.StatusOK, map[string]any{
		fieldIssuer:        p.Issuer(),
		fieldJWKSURI:       base + RouteJWKS,
		fieldTokenEndpoint: base + RouteToken,
		fieldIntrospection: base + RouteIntrospect,
		fieldRevocation:    base + RouteRevoke,
		fieldAlgsSupported: []string{string(RS256), string(ES256)},
	})
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	p.jwksFetches.Add(1)

	if p.effective().Kind == JWKSUnreachable {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	writeJSON(w, http.StatusOK, p.PublishedSet())
}

func (p *Provider) token(w http.ResponseWriter, _ *http.Request) {
	minted, err := p.TrappedToken()
	if err != nil {
		writeJSON(
			w,
			http.StatusInternalServerError,
			map[string]string{"error": err.Error()},
		)
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		fieldToken:   minted,
		fieldSubject: DefaultSubject,
	})
}

func (p *Provider) introspect(w http.ResponseWriter, r *http.Request) {
	p.introspects.Add(1)

	trap := p.effective()

	switch trap.Kind {
	case IntrospectionError:
		w.WriteHeader(http.StatusServiceUnavailable)
		return

	case IntrospectionMalformed:
		w.Header().Set(headerContentType, mimeJSON)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(malformedBody))
		return

	case IntrospectionSlow:
		select {
		case <-time.After(trap.Delay):
		case <-r.Context().Done():
			return
		case <-p.closed:
			return
		}

	default:
	}

	credential := credentialFrom(r)

	p.mu.RLock()
	held, known := p.grants[credential]
	active := known && held.active
	subject := ""
	if known {
		subject = held.subject
	}
	p.mu.RUnlock()

	body := Introspection{Active: active}
	if active {
		body.Subject = subject
	}

	writeJSON(w, http.StatusOK, body)
}

func (p *Provider) revokeRoute(w http.ResponseWriter, r *http.Request) {
	credential := credentialFrom(r)

	if err := p.revoke(credential); err != nil {
		writeJSON(
			w,
			http.StatusNotFound,
			map[string]string{"error": err.Error()},
		)
		return
	}

	w.WriteHeader(http.StatusOK)
}

func credentialFrom(r *http.Request) string {
	if token := r.URL.Query().Get(ParamToken); token != "" {
		return token
	}

	r.Body = http.MaxBytesReader(nil, r.Body, maxFormBytes)

	if err := r.ParseForm(); err != nil {
		return ""
	}

	return r.PostFormValue(ParamToken)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set(headerContentType, mimeJSON)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
