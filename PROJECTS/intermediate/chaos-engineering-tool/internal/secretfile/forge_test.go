/*
©AngelaMos | 2026
forge_test.go

Tests for copies of a credential that are signed with an empty key

jwt() signs without the code under test, so the copies are compared with the
format and not with themselves.

Tests:
  A copy of a JWT keeps its claims and its header, and a nonce changes the copy
  A copy of a token of the range is valid under an empty key
  A format that khaos cannot sign is reported

Connects to:
  forge.go, token.go - the code under test
*/

package secretfile

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"strings"
	"testing"
)

const claims = `{"sub":"alice","aud":["shop"],"exp":1.9e9}`

func jwt(header string, digest func() hash.Hash, key []byte) string {
	encode := base64.RawURLEncoding.EncodeToString
	input := encode([]byte(header)) + "." + encode([]byte(claims))
	mac := hmac.New(digest, key)
	mac.Write([]byte(input))

	return input + "." + encode(mac.Sum(nil))
}

func TestAForgedJWTIsTheAcceptedOneUnderAnEmptyKey(t *testing.T) {
	for algorithm, digest := range map[string]func() hash.Hash{
		"HS256": sha256.New, "HS384": sha512.New384, "HS512": sha512.New,
	} {
		t.Run(algorithm, func(t *testing.T) {
			header := fmt.Sprintf(
				`{"typ":"JWT","alg":%q,"kid":"k1"}`, algorithm,
			)
			accepted := jwt(header, digest, []byte("a-real-key"))

			plain, ok := Forge(accepted, "")
			if want := jwt(header, digest, nil); !ok || plain != want {
				t.Fatalf("forged %q (%v), want %q", plain, ok, want)
			}

			fresh, ok := Forge(accepted, "nonce")
			if !ok || fresh == plain {
				t.Fatalf("a nonce changed nothing: %q (%v)", fresh, ok)
			}
			segments := strings.Split(fresh, ".")
			raw, err := base64.RawURLEncoding.DecodeString(segments[0])
			if err != nil {
				t.Fatal(err)
			}
			if fresh != jwt(string(raw), digest, nil) {
				t.Fatalf("%q does not verify under the empty key", fresh)
			}
			var fields map[string]string
			if err := json.Unmarshal(raw, &fields); err != nil {
				t.Fatal(err)
			}
			for name, want := range map[string]string{
				"alg": algorithm, "typ": "JWT", "kid": "k1",
			} {
				if fields[name] != want {
					t.Errorf(
						"header %s = %q, want %q",
						name,
						fields[name],
						want,
					)
				}
			}
		})
	}
}

func TestAForgedRangeCredentialVerifiesUnderAnEmptyKey(t *testing.T) {
	accepted := Token([]byte("a-real-key"), "one")

	forged, ok := Forge(accepted, "two")
	if !ok || !Verify(forged, nil) || forged == accepted {
		t.Fatalf("forged %q (%v) from %q", forged, ok, accepted)
	}
}

func TestAFormatKhaosCannotSignIsReported(t *testing.T) {
	rs256 := jwt(`{"alg":"RS256"}`, sha256.New, []byte("k"))

	for name, accepted := range map[string]string{
		"opaque":                  "3f1c0a77e5b94d0e",
		"nothing":                 "",
		"three words":             "not.a.token",
		"an asymmetric signature": rs256,
		"no signature":            strings.Replace(rs256, ".", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if forged, ok := Forge(accepted, "nonce"); ok {
				t.Fatalf(
					"khaos says it can sign %q and made %q",
					accepted,
					forged,
				)
			}
		})
	}
}
