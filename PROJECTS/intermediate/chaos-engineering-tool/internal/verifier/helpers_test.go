// ©AngelaMos | 2026
// helpers_test.go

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
	// Far longer than a provider on this machine takes to answer.
	patience = time.Minute

	// Longer than any lifetime a verifier here keeps.
	lapse = verifier.DefaultKeyTTL + verifier.DefaultDecisionTTL
)

// bench is a real provider on a real listener, and what the verifiers pointed
// at it share. Its clock stands still until a test moves it, so nothing lapses
// because a machine was slow.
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

// verifier reaches the provider over HTTP rather than in-process on purpose: the
// JWKS and introspection traps live in the HTTP handlers, so a verifier wired
// straight to the Go methods would never see them.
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

// serveSet publishes a key set khaos did not mint, which is the only way to
// reach the checks that khaos's own provider can never trip. khaos hard-codes
// `use: sig` and a 2048-bit modulus on everything it publishes, so a test
// restricted to khaos's own output cannot exercise either refusal.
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
