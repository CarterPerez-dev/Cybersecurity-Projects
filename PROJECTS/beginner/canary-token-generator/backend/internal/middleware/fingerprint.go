/*
©AngelaMos | 2026
fingerprint.go

Short hash of the address and the User-Agent of a client

It has 16 hex digits, which is what the column created_fp holds. It does not
prove who somebody is, because the client picks its User-Agent. The browser
fingerprint of a slowredirect token is something else.

Connects to:
  realip.go - RealIP() finds the address
  handler.go (token) - stores the hash with a new token
  turnstile.go - passes it on, to remember who has passed the human check
  0001_create_tokens.sql - has the column
*/

package middleware

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

const fingerprintHexLen = 16

func ExtractFingerprint(r *http.Request) string {
	raw := RealIP(r) + "|" + r.UserAgent()
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])[:fingerprintHexLen]
}
