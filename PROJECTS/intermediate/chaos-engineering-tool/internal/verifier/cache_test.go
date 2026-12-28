// ©AngelaMos | 2026
// cache_test.go

package verifier

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/idp"
)

const strangers = 50

func remembering(t *testing.T) (*Verifier, *idp.Provider, *time.Time) {
	t.Helper()

	provider, err := idp.New(idp.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.Listen("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = provider.Close() })

	refusing := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"active":false}`)
		},
	))
	t.Cleanup(refusing.Close)

	now := time.Now().UTC()
	v := New(Config{
		Issuer:        provider.Issuer(),
		JWKSURI:       provider.Issuer() + idp.RouteJWKS,
		IntrospectURI: refusing.URL,
		Now:           func() time.Time { return now },
		Client:        &http.Client{Timeout: time.Minute},
	})

	return v, provider, &now
}

func TestTheVerifierKeepsNothingThatHasLapsed(t *testing.T) {
	v, provider, now := remembering(t)

	honest, err := provider.HonestToken()
	if err != nil {
		t.Fatal(err)
	}
	token, err := idp.Parse(honest)
	if err != nil {
		t.Fatal(err)
	}

	for stranger := range strangers {
		v.Decide(fmt.Sprintf("opaque-%d", stranger))
		v.Decide(idp.Retarget(token, fmt.Sprintf("kid-%d", stranger)))
		*now = now.Add(DefaultDecisionTTL + DefaultNegativeTTL)
	}

	if len(v.decisions) != 1 || len(v.unknownKids) != 1 {
		t.Fatalf(
			"%d decisions and %d key names are held, and all but the last of %d have lapsed",
			len(v.decisions),
			len(v.unknownKids),
			strangers,
		)
	}
}

func TestAFullCacheTakesNothingNewAndKeepsWhatItHas(t *testing.T) {
	now := time.Now()
	later := now.Add(time.Minute)

	cache := Cache[int]{}
	for entry := range CacheLimit + strangers {
		cache.Put(fmt.Sprint(entry), entry, now, later)
	}
	if len(cache) != CacheLimit {
		t.Fatalf("%d entries, and the limit is %d", len(cache), CacheLimit)
	}

	if _, held := cache.Get(fmt.Sprint(CacheLimit), now); held {
		t.Error("an entry past the limit was taken")
	}
	cache.Put("0", strangers, now, later)
	if value, held := cache.Get("0", now); !held || value != strangers {
		t.Errorf("an entry it holds reads %d, %v after an update", value, held)
	}

	cache.Put("new", 1, later.Add(time.Second), later.Add(time.Minute))
	if len(cache) != 1 {
		t.Errorf("%d entries are held once the others have lapsed", len(cache))
	}
}
