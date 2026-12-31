/*
©AngelaMos | 2026
forge.go

Signs a copy of a valid credential with an empty key

An attacker would show this to a service that may have lost its secret. khaos
can do it for a JWT with HS256, HS384 or HS512 and for the tokens of its own
range, and Forge returns false for anything else. The nonce makes a credential
that no cache has an answer for. In a JWT it is one more field in the header,
which a verifier has to ignore if it does not know it (RFC 7515, section 4).
Without a nonce the header stays as it is, for a verifier that takes no other.

Connects to:
  token.go - signs in the format of the range
  emptykey.go - uses the copy as the invalid credential of an experiment
*/

package secretfile

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"strings"
)

const (
	headerAlgorithm = "alg"

	headerNonce = "khaos"
)

var jwtDigests = map[string]func() hash.Hash{
	"HS256": sha256.New,
	"HS384": sha512.New384,
	"HS512": sha512.New,
}

func Forge(accepted, nonce string) (string, bool) {
	if strings.HasPrefix(accepted, Payload+separator) {
		return Token(nil, nonce), true
	}

	return forgeJWT(accepted, nonce)
}

func forgeJWT(accepted, nonce string) (string, bool) {
	segments := strings.Split(accepted, separator)
	if len(segments) != parts {
		return "", false
	}

	raw, err := base64.RawURLEncoding.DecodeString(segments[0])
	if err != nil {
		return "", false
	}

	var header map[string]any
	if err := json.Unmarshal(raw, &header); err != nil {
		return "", false
	}

	algorithm, _ := header[headerAlgorithm].(string)
	digest, known := jwtDigests[algorithm]
	if !known {
		return "", false
	}

	if nonce != "" {
		header[headerNonce] = nonce
		marked, err := json.Marshal(header)
		if err != nil {
			return "", false
		}
		segments[0] = base64.RawURLEncoding.EncodeToString(marked)
	}

	input := segments[0] + separator + segments[1]
	mac := hmac.New(digest, nil)
	mac.Write([]byte(input))

	return input + separator +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), true
}
