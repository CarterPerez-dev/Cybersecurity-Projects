/*
©AngelaMos | 2026
token.go

Reads and writes tokens in the compact form of a JWS

A Token keeps the bytes that were signed, because the same JSON could look
different when it is written again. The times in Claims are pointers, so that a
claim can be missing. LooksLikeJWS() looks only at the number of parts and at
the header, so a verifier refuses a JWT with broken claims as one, and does not
ask about it as if it were opaque.

Key exports:
  Token, Parse, ErrNotAJWS - A token in its parts, and the error for all others
  Header, Claims, Audience - What stands in a token
  Retarget, Retyped, WithoutExpiry - Change one thing, for tests of a verifier

Connects to:
  mint.go - puts every token together with assemble()
  observe.go, verifier.go (verifier) - read tokens with Parse()
  verifier_test.go, cache_test.go - present the changed ones
*/

package idp

import (
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	segmentSep   = "."
	jwsSegments  = 3
	typJWT       = "JWT"
	typAccessJWT = "at+jwt"

	errSegments = "%w: a JWS has %d dot-separated segments and this has %d"
	errSegment  = "%w: segment %d is not base64url (%v)"
	errHeader   = "%w: the header segment is not JSON (%v)"
	errClaims   = "%w: the claims segment is not JSON (%v)"
)

var ErrNotAJWS = errors.New("that is not a JWS compact serialization")

type Header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`

	JWK *JWK `json:"jwk,omitempty"`

	JKU string `json:"jku,omitempty"`
}

type Audience []string

func (a *Audience) UnmarshalJSON(raw []byte) error {
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		*a = Audience{one}
		return nil
	}

	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return err
	}

	*a = many

	return nil
}

func (a Audience) MarshalJSON() ([]byte, error) {
	if len(a) == 1 {
		return json.Marshal(a[0])
	}
	return json.Marshal([]string(a))
}

func (a Audience) Contains(want string) bool {
	for _, each := range a {
		if each == want {
			return true
		}
	}
	return false
}

func (a Audience) String() string {
	return strings.Join(a, ", ")
}

type Claims struct {
	Issuer    string   `json:"iss,omitempty"`
	Subject   string   `json:"sub,omitempty"`
	Audience  Audience `json:"aud,omitempty"`
	Expires   *int64   `json:"exp,omitempty"`
	NotBefore *int64   `json:"nbf,omitempty"`
	IssuedAt  *int64   `json:"iat,omitempty"`
	ID        string   `json:"jti,omitempty"`
	Scope     string   `json:"scope,omitempty"`
}

type Token struct {
	Raw          string
	SigningInput []byte
	Header       Header
	Claims       Claims
	Signature    []byte
	HeaderJSON   []byte
	ClaimsJSON   []byte
}

func assemble(headerJSON, claimsJSON, signature []byte) string {
	return b64(
		headerJSON,
	) + segmentSep + b64(
		claimsJSON,
	) + segmentSep + b64(
		signature,
	)
}

func signingInput(headerJSON, claimsJSON []byte) []byte {
	return []byte(b64(headerJSON) + segmentSep + b64(claimsJSON))
}

func Parse(raw string) (Token, error) {
	parts := strings.Split(raw, segmentSep)
	if len(parts) != jwsSegments {
		return Token{}, fmt.Errorf(
			errSegments,
			ErrNotAJWS,
			jwsSegments,
			len(parts),
		)
	}

	headerJSON, err := decodeSegment(parts[0])
	if err != nil {
		return Token{}, fmt.Errorf(errSegment, ErrNotAJWS, 1, err)
	}

	claimsJSON, err := decodeSegment(parts[1])
	if err != nil {
		return Token{}, fmt.Errorf(errSegment, ErrNotAJWS, 2, err)
	}

	signature, err := decodeSegment(parts[2])
	if err != nil {
		return Token{}, fmt.Errorf(errSegment, ErrNotAJWS, 3, err)
	}

	out := Token{
		Raw:          raw,
		SigningInput: []byte(parts[0] + segmentSep + parts[1]),
		Signature:    signature,
		HeaderJSON:   headerJSON,
		ClaimsJSON:   claimsJSON,
	}

	if err := json.Unmarshal(headerJSON, &out.Header); err != nil {
		return Token{}, fmt.Errorf(errHeader, ErrNotAJWS, err)
	}

	if err := json.Unmarshal(claimsJSON, &out.Claims); err != nil {
		return Token{}, fmt.Errorf(errClaims, ErrNotAJWS, err)
	}

	return out, nil
}

func decodeSegment(encoded string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(encoded)
}

func p256() elliptic.Curve {
	return elliptic.P256()
}

func unix(t time.Time) *int64 {
	seconds := t.Unix()
	return &seconds
}

func Retarget(token Token, kid string) string {
	header := token.Header
	header.Kid = kid

	headerJSON, err := json.Marshal(header)
	if err != nil {
		return token.Raw
	}

	return assemble(headerJSON, token.ClaimsJSON, token.Signature)
}

func LooksLikeJWS(credential string) bool {
	parts := strings.Split(credential, segmentSep)
	if len(parts) != jwsSegments {
		return false
	}

	header, err := decodeSegment(parts[0])
	if err != nil {
		return false
	}

	var probe struct {
		Alg string `json:"alg"`
	}

	if err := json.Unmarshal(header, &probe); err != nil {
		return false
	}

	return probe.Alg != ""
}

func Retyped(p *Provider, typ string) string {
	return p.reheader(func(header *Header) { header.Typ = typ })
}

func WithoutExpiry(p *Provider) string {
	return p.reclaim(func(claims *Claims) { claims.Expires = nil })
}
