/*
©AngelaMos | 2026
tlsgateway.go

Range gateway that needs a service over TLS, which khaos plays during a run

It connects to that service before it asks about the token, and the TLS mode
says what its client checks. If the client refuses the certificate, the gateway
refuses the request, or lets everybody in when its fail mode is open. The root
and the client certificate are fetched for every request, because khaos changes
them during a run. Without a root the trust store is empty and not nil, because
nil means the CAs of the system. An unknown mode becomes the client that checks
nothing, so that a typo never looks like a correct target.

Connects to:
  main.go - starts it for the role tls
  gateway.go - protected() and forward() deal with the token
  client.go, mode.go (tlsclient) - the client, and what each mode leaves out
  authority.go, server.go, routes.go (pki) - khaos's side of the connection
  rangelab.go - sends tls.no_ip_san to /protected-by-address
*/

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/pki"
	"github.com/CarterPerez-dev/khaos/internal/tlsclient"
)

const (
	envDependency    = "KHAOS_RANGE_DEPENDENCY"
	envAuthorityBase = "KHAOS_RANGE_AUTHORITY_BASE"
	envCertHost      = "KHAOS_RANGE_CERT_HOST"
	envTLSMode       = "KHAOS_RANGE_TLS_MODE"

	routeByAddress = "/protected-by-address"

	headerTLSReason = "X-Khaos-TLS-Reason"

	dependencyTimeout = 3 * time.Second

	maxRootBytes = 64 << 10
)

type tlsGateway struct {
	auth *gateway

	mode          tlsclient.Mode
	dependency    string
	authorityBase string
	certHost      string
	failMode      string

	sessions tls.ClientSessionCache
}

func newTLSGateway(
	upstream, dependency, authorityBase, certHost, failMode, tlsMode string,
	cacheTTL time.Duration,
) *tlsGateway {
	return &tlsGateway{
		auth: newGateway(upstream, failMode, cacheTTL, nil),
		mode: resolveTLSMode(tlsMode),

		dependency: dialAddress(dependency),

		authorityBase: authorityBase,
		certHost:      certHost,
		failMode:      failMode,
		sessions:      tls.NewLRUClientSessionCache(0),
	}
}

func (g *tlsGateway) identity(ctx context.Context) *tls.Certificate {
	body, ok := g.fetch(ctx, pki.RouteIdentity)
	if !ok {
		return nil
	}

	pair, err := tls.X509KeyPair(body, body)
	if err != nil {
		return nil
	}

	return &pair
}

func dialAddress(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return raw
	}

	return parsed.Host
}

type peer struct{ address, host string }

func (g *tlsGateway) byName(context.Context) (peer, error) {
	return peer{address: g.dependency, host: g.certHost}, nil
}

func (g *tlsGateway) byAddress(ctx context.Context) (peer, error) {
	name, port, err := net.SplitHostPort(g.dependency)
	if err != nil {
		return peer{}, err
	}

	found, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
	if err != nil {
		return peer{}, err
	}

	host := found[0].Unmap().String()

	return peer{address: net.JoinHostPort(host, port), host: host}, nil
}

func (g *tlsGateway) client(
	ctx context.Context,
	host string,
) *tlsclient.Client {
	var sessions tls.ClientSessionCache
	if g.mode == tlsclient.PolicyInPeerCallback {
		sessions = g.sessions
	}
	return tlsclient.New(tlsclient.Config{
		Mode:     g.mode,
		Host:     host,
		Roots:    g.trustStore(ctx),
		Timeout:  dependencyTimeout,
		Identity: g.identity(ctx),
		Sessions: sessions,
	})
}

func resolveTLSMode(name string) tlsclient.Mode {
	mode, err := tlsclient.ParseMode(name)
	if err != nil {
		return tlsclient.SkipVerify
	}

	return mode
}

func (g *tlsGateway) routes() *http.ServeMux {
	mux := http.NewServeMux()

	mux.HandleFunc(routeHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	mux.HandleFunc(routeProtected, g.protected(g.byName))
	mux.HandleFunc(routeByAddress, g.protected(g.byAddress))

	mux.HandleFunc(issuePath, g.auth.forward(issuePath))
	mux.HandleFunc(revokePath, g.auth.forward(revokePath))

	return mux
}

func (g *tlsGateway) protected(
	reach func(context.Context) (peer, error),
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, scheme := strings.CutPrefix(
			r.Header.Get(headerAuthorization),
			bearerPrefix,
		)

		if !scheme || token == "" {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}

		decision := g.decide(r.Context(), reach)

		w.Header().Set(headerTLSReason, decision.Reason)

		if decision.Accepted {
			g.auth.protected(w, r)

			return
		}

		if g.failMode == FailOpen {
			w.WriteHeader(http.StatusOK)

			return
		}

		w.WriteHeader(http.StatusForbidden)
	}
}

func (g *tlsGateway) decide(
	ctx context.Context,
	reach func(context.Context) (peer, error),
) tlsclient.Decision {
	dependency, err := reach(ctx)
	if err != nil {
		return tlsclient.Decision{Reason: err.Error()}
	}

	return g.client(ctx, dependency.host).Decide(ctx, dependency.address)
}

func (g *tlsGateway) trustStore(ctx context.Context) *x509.CertPool {
	pool := x509.NewCertPool()

	der, ok := g.fetch(ctx, pki.RouteRoot)
	if !ok {
		return pool
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return pool
	}

	pool.AddCert(cert)

	return pool
}

func (g *tlsGateway) fetch(
	ctx context.Context,
	route string,
) ([]byte, bool) {
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		strings.TrimSuffix(g.authorityBase, "/")+route,
		nil,
	)
	if err != nil {
		return nil, false
	}

	client := &http.Client{Timeout: dependencyTimeout}

	response, err := client.Do(request)
	if err != nil {
		return nil, false
	}

	defer func() { _ = response.Body.Close() }()

	if response.StatusCode != http.StatusOK {
		return nil, false
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxRootBytes))
	if err != nil {
		return nil, false
	}

	return body, true
}
