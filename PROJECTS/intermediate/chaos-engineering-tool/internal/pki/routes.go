/*
©AngelaMos | 2026
routes.go

The HTTP routes of the authority, and the page of the dependency that it plays

/crl and /ocsp serve what the armed chain has, and answer 503 before there is
one. refuse() closes a single connection, so /healthz still answers while one of
them is unreachable. An OCSP request in the URL is base64 and can have // in it,
which a ServeMux would answer with a redirect. /root has the CA that a target
should trust, and CASwap changes it.

Connects to:
  server.go - runs both handlers
  chain.go, mutual.go - have the answers, and the client certificate
  observe_revocation.go - marks khaos's own requests, which are not counted
  tlsgateway.go - gets the root and the client certificate here
*/

package pki

import (
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	routeDependency = "/"
	dependencyBody  = "khaos range dependency"

	routeOCSPByURL = RouteOCSP + "/"

	headerProbe = "X-Khaos-Probe"
	probeValue  = "confirmation"
)

func (a *Authority) routes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(RouteCRL, a.serveCRL)
	mux.HandleFunc(RouteOCSP, a.serveOCSP)
	mux.HandleFunc(RouteHealth, a.serveHealth)
	mux.HandleFunc(RouteRoot, a.serveRoot)
	mux.HandleFunc(RouteIdentity, a.serveIdentity)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, routeOCSPByURL) {
			a.serveOCSP(w, r)

			return
		}

		mux.ServeHTTP(w, r)
	})
}

func (a *Authority) serveRoot(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set(headerType, mimeDER)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(a.TrustedRoot().Raw)
}

func (a *Authority) dependencyRoutes() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc(
		routeDependency,
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, dependencyBody)
		},
	)

	return mux
}

func (a *Authority) serveHealth(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, healthBody)
}

func (a *Authority) serveCRL(w http.ResponseWriter, r *http.Request) {
	a.countCRL(r)

	chain, err := a.Served()
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	der, reachable := chain.CRL()
	if !reachable {
		refuse(w)

		return
	}

	w.Header().Set(headerType, mimePKIX)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}

func (a *Authority) serveOCSP(w http.ResponseWriter, r *http.Request) {
	a.countOCSP(r)

	chain, err := a.Served()
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	der, reachable := chain.OCSP()
	if !reachable {
		refuse(w)

		return
	}

	w.Header().Set(headerType, mimeOCSP)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}

func refuse(w http.ResponseWriter) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)

		return
	}

	conn, _, err := hijacker.Hijack()
	if err != nil {
		return
	}

	_ = conn.Close()
}

func (a *Authority) countCRL(r *http.Request) {
	if r.Header.Get(headerProbe) != probeValue {
		a.contact().crlFetches.Add(1)
	}
}

func (a *Authority) countOCSP(r *http.Request) {
	if r.Header.Get(headerProbe) != probeValue {
		a.contact().ocspQueries.Add(1)
	}
}

func (a *Authority) Now() time.Time {
	return a.clock()
}
