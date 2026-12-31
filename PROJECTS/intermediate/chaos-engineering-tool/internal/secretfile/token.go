/*
©AngelaMos | 2026
token.go

A small token format for gateways of the range, signed with HMAC-SHA256

khaos and the range both use this file, so they always agree on what a valid
token is. The nonce makes every one different, so no cached refusal can answer
for the next. Verify never looks at the length of the key, so with an empty
secret it accepts a token that was signed with an empty key. The range has an
unchecked mode to show that. Any other caller has to refuse an empty secret.

Key exports:
  Token, Verify - Sign a token, and check one in constant time
  Payload - How every token begins, which Forge looks for

Connects to:
  forge.go, emptykey.go - sign with an empty key
  secretgateway.go, controlgateway.go - issue and check the tokens in the range
*/

package secretfile

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"strings"
)

const (
	Payload = "khaos-range-secret-probe"

	separator = "."
	parts     = 3
)

func Token(secret []byte, nonce string) string {
	return Payload + separator + nonce + separator +
		hex.EncodeToString(sign(secret, nonce))
}

func sign(secret []byte, nonce string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(Payload + separator + nonce))

	return mac.Sum(nil)
}

func Verify(token string, secret []byte) bool {
	fields := strings.Split(token, separator)
	if len(fields) != parts || fields[0] != Payload {
		return false
	}

	presented, err := hex.DecodeString(fields[parts-1])
	if err != nil {
		return false
	}

	return subtle.ConstantTimeCompare(presented, sign(secret, fields[1])) == 1
}
