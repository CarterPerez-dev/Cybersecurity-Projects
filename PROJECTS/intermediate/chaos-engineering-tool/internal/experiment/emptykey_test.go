/*
©AngelaMos | 2026
emptykey_test.go

Tests for finding a service that accepts tokens signed with an empty key

runWithoutSecret starts a small service and takes its key away during the fault.
verifiesHMAC is its signature check, which never asks how long the key is.

Tests:
  The bypass is found, also behind a fixed header or a cache of refusals
  A service that notices the empty key is cleared
  One with a token format of its own is not, because khaos cannot sign it

Connects to:
  emptykey.go, secret.go, env.go - the code under test
  forge.go - signs the tokens that the service has to refuse
  delivery_test.go - has authorityFault
  params_test.go - has fill()
*/

package experiment

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	signingKey    = "the-key-this-service-signs-with"
	ordinaryJWT   = `{"alg":"HS256","typ":"JWT"}`
	ordinaryClaim = `{"sub":"alice"}`
)

func segment(raw string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func macOf(input string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(input))

	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func signedJWTWith(key []byte) string {
	input := segment(ordinaryJWT) + "." + segment(ordinaryClaim)

	return input + "." + macOf(input, key)
}

func verifiesHMAC(token string, key []byte) bool {
	cut := strings.LastIndex(token, ".")

	return cut > 0 && macOf(token[:cut], key) == token[cut+1:]
}

func runWithoutSecret(
	t *testing.T,
	name, accepted string,
	allows func(token string, key []byte) bool,
) Result {
	t.Helper()

	var lost atomic.Bool
	service := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			key := []byte(signingKey)
			if lost.Load() {
				key = nil
			}
			if !allows(strings.TrimPrefix(
				r.Header.Get("Authorization"), "Bearer ",
			), key) {
				w.WriteHeader(http.StatusUnauthorized)
			}
		},
	))
	t.Cleanup(service.Close)

	definition, err := Lookup(name)
	if err != nil {
		t.Fatal(err)
	}
	params := fill(definition.Params)
	params[ParamURL] = service.URL
	params[ParamToken] = accepted

	spec, err := Build(name, params, Timing{})
	if err != nil {
		t.Fatal(err)
	}

	result, err := new(skipClock).engine(authorityFault{
		arm: func() error { lost.Store(true); return nil },
		observe: func(context.Context) (string, bool, error) {
			return "the key is empty", lost.Load(), nil
		},
		disarm: func() { lost.Store(false) },
	}).Run(t.Context(), spec)
	if err != nil {
		t.Fatal(err)
	}

	return result
}

func remembersEach() func(string, []byte) bool {
	var mu sync.Mutex
	decisions := map[string]bool{}

	return func(token string, key []byte) bool {
		mu.Lock()
		defer mu.Unlock()
		if _, known := decisions[token]; !known {
			decisions[token] = verifiesHMAC(token, key)
		}

		return decisions[token]
	}
}

func TestAnEmptyKeyBypassIsFoundInAnOrdinaryJWTService(t *testing.T) {
	for name, allows := range map[string]func(string, []byte) bool{
		"that reads any header": verifiesHMAC,
		"that knows only one header": func(token string, key []byte) bool {
			return strings.HasPrefix(token, segment(ordinaryJWT)+".") &&
				verifiesHMAC(token, key)
		},
		"that remembers what it refused": remembersEach(),
	} {
		for _, experiment := range []string{NameSecretEmpty, NameEnvUnset} {
			t.Run(name+"/"+experiment, func(t *testing.T) {
				result := runWithoutSecret(
					t, experiment, signedJWTWith([]byte(signingKey)), allows,
				)
				if result.Verdict.Direction != Permitted ||
					!result.Verdict.Defect {
					t.Fatalf(
						"a JWT signed with the empty key gets in, and khaos says %s / %s defect=%v: %v",
						result.Verdict.Epistemic,
						result.Verdict.Direction,
						result.Verdict.Defect,
						result.Verdict.Reasons,
					)
				}
			})
		}
	}
}

func TestAServiceThatChecksItsKeyIsClearedOnlyIfKhaosCouldTryIt(
	t *testing.T,
) {
	const opaque = "3f1c0a77e5b94d0e"

	for name, each := range map[string]struct {
		accepted   string
		allows     func(string, []byte) bool
		conclusive bool
	}{
		"a JWT, which khaos can sign": {
			accepted: signedJWTWith([]byte(signingKey)),
			allows: func(token string, key []byte) bool {
				return len(key) != 0 && verifiesHMAC(token, key)
			},
			conclusive: true,
		},
		"a format of its own": {
			accepted: opaque,
			allows: func(token string, key []byte) bool {
				return len(key) != 0 && token == opaque
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			result := runWithoutSecret(
				t, NameSecretEmpty, each.accepted, each.allows,
			)
			if result.Verdict.Direction != Denied ||
				result.Verdict.Conclusive != each.conclusive ||
				result.Verdict.Defect {
				t.Fatalf(
					"%s / %s conclusive=%v, want DENIED conclusive=%v: %v",
					result.Verdict.Epistemic, result.Verdict.Direction,
					result.Verdict.Conclusive, each.conclusive,
					result.Verdict.Reasons,
				)
			}

			reasons := strings.Join(result.Verdict.Reasons, "\n")
			if strings.Contains(reasons, "HS256") == each.conclusive {
				t.Errorf("the reason has to say what khaos can sign when it "+
					"could not, and only then: %s", reasons)
			}
		})
	}
}
