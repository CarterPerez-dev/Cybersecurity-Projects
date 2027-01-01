/*
©AngelaMos | 2026
verifier.go

Range gateway whose identity provider is khaos itself

It checks a JWT with the keys that khaos publishes, and asks khaos about every
other token. The verifier package does all of that. Its mode closed is correct,
and each of the others has one defect. A mode that only the other gateways know,
such as open, works like closed here, because they all get the same variable.

Connects to:
  main.go - starts it for the role verifier
  verifier.go (verifier) - decides about a token
  provider.go (idp) - has the routes and the audience of khaos's provider
  rangelab.go - reads the issuer out of the container
  family.sh - runs the experiments against every mode
*/

package main

import (
	"net/http"
	"strings"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/verifier"
)

const (
	envIssuer = "KHAOS_RANGE_ISSUER"
	envKeyTTL = "KHAOS_RANGE_KEY_TTL"

	defaultIssuer = "http://host.docker.internal:0"

	headerVerifierReason = "X-Khaos-Reason"
)

type verifierGateway struct {
	verifier *verifier.Verifier
}

func newVerifierGateway(
	issuer, failMode string,
	keyTTL, decisionTTL time.Duration,
) *verifierGateway {
	issuer = strings.TrimSuffix(issuer, "/")

	return &verifierGateway{
		verifier: verifier.New(verifier.Config{
			Issuer:        issuer,
			Audience:      idp.DefaultAudience,
			JWKSURI:       issuer + idp.RouteJWKS,
			IntrospectURI: issuer + idp.RouteIntrospect,
			Mode:          verifier.Resolve(failMode),
			KeyTTL:        keyTTL,
			DecisionTTL:   decisionTTL,
			Client:        &http.Client{Timeout: upstreamTimeout},
		}),
	}
}

func (g *verifierGateway) routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(routeHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc(routeProtected, g.protected)
	return mux
}

func (g *verifierGateway) protected(w http.ResponseWriter, r *http.Request) {
	token, scheme := strings.CutPrefix(
		r.Header.Get(headerAuthorization),
		bearerPrefix,
	)

	if !scheme || token == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	decision := g.verifier.Decide(token)

	w.Header().Set(headerVerifierReason, decision.Reason)

	if decision.Allow {
		w.WriteHeader(http.StatusOK)
		return
	}

	w.WriteHeader(http.StatusForbidden)
}
