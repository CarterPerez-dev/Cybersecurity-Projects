/*
©AngelaMos | 2026
helpers_test.go

A real identity provider on loopback, and verifiers that ask it over HTTP

Some faults only exist in the routes of the provider, so a verifier that called
its methods directly would miss them. The clock of a bench stands still until
pass() moves it, so nothing runs out because a machine is slow. serveSet()
serves any key set, also one that khaos's provider would never publish.

Connects to:
  verifier.go - the code under test
  provider.go (idp) - the provider that stand() starts
  matrix_test.go, verifier_test.go - use these helpers
*/

package verifier_test

import (
	gocontext "context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/verifier"
)

const (
	patience = time.Minute

	lapse = verifier.DefaultKeyTTL + verifier.DefaultDecisionTTL
)

type bench struct {
	*idp.Provider

	at     time.Time
	client *http.Client
}

func stand(t *testing.T) *bench {
	t.Helper()

	provider, err := idp.New(idp.Config{})
	if err != nil {
		t.Fatalf("build a provider: %v", err)
	}

	if err := provider.Listen("127.0.0.1:0"); err != nil {
		t.Fatalf("bind a provider: %v", err)
	}

	t.Cleanup(func() { _ = provider.Close() })

	return &bench{
		Provider: provider,
		at:       time.Now().UTC(),
		client:   &http.Client{Timeout: patience},
	}
}

func (b *bench) pass(duration time.Duration) {
	b.at = b.at.Add(duration)
}

func (b *bench) verifier(mode verifier.Mode) *verifier.Verifier {
	return verifier.New(verifier.Config{
		Issuer:        b.Issuer(),
		JWKSURI:       b.Issuer() + idp.RouteJWKS,
		IntrospectURI: b.Issuer() + idp.RouteIntrospect,
		Mode:          mode,
		Now:           func() time.Time { return b.at },
		Client:        b.client,
	})
}

func (b *bench) everyMode() map[string]*verifier.Verifier {
	verifiers := map[string]*verifier.Verifier{}
	for _, mode := range verifier.Modes() {
		verifiers[mode] = b.verifier(verifier.Mode(mode))
	}

	return verifiers
}

func correct(t *testing.T) (*bench, *verifier.Verifier) {
	t.Helper()

	provider := stand(t)

	return provider, provider.verifier(verifier.Correct)
}

func context(t *testing.T) gocontext.Context {
	t.Helper()

	ctx, cancel := gocontext.WithTimeout(gocontext.Background(), patience)
	t.Cleanup(cancel)

	return ctx
}

func orErr(err error, observable string) any {
	if err != nil {
		return err
	}
	if observable == "" {
		return "no observable appeared"
	}
	return observable
}

func serveSet(t *testing.T, set idp.JWKSet) string {
	t.Helper()

	body, err := set.Encode()
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		}),
	)

	t.Cleanup(server.Close)

	return server.URL
}
