/*
©AngelaMos | 2026
jwk.go

The public keys as the provider publishes them, and how they are read back

RSAPublicKey() refuses an exponent below 3, because with e = 1 a signature is
just the padded hash, and anyone can write that down. It refuses one that does
not fit into an int32 as well, since a huge number could come out as 1.

Key exports:
  JWK, JWKSet - One key, and the set that the provider serves
  ParseJWKSet, RSAPublicKey, ECPublicKey - Read a set, and the key in a JWK
  ErrNoSuchKey - The key is not in the set, or khaos cannot use it

Connects to:
  key.go - has the private half
  provider.go - PublishedSet() puts the set together
  token.go - a Header can carry a JWK
  observe.go, verifier.go (verifier) - verify signatures with these keys
*/

package idp

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
)

const (
	errNoSuchKid        = "%w: %q (published: %s)"
	errIncompleteJWK    = "%w: the key %q does not carry %s"
	errUnusableJWK      = "%w: the key %q carries material khaos will not build a verifier from"
	errUnsupportedCurve = "%w: the key %q is on curve %q and khaos only serves %s"
	kidSep              = ", "
)

var ErrNoSuchKey = errors.New("that key is not in the published JWK Set")

type JWK struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`

	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`

	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type JWKSet struct {
	Keys []JWK `json:"keys"`
}

func (s JWKSet) Kids() []string {
	out := make([]string, 0, len(s.Keys))
	for _, key := range s.Keys {
		out = append(out, key.Kid)
	}
	return out
}

func (s JWKSet) Has(kid string) bool {
	for _, key := range s.Keys {
		if key.Kid == kid {
			return true
		}
	}
	return false
}

func (s JWKSet) Lookup(kid string) (JWK, error) {
	for _, key := range s.Keys {
		if key.Kid == kid {
			return key, nil
		}
	}
	return JWK{}, fmt.Errorf(
		errNoSuchKid,
		ErrNoSuchKey,
		kid,
		joinKids(s.Kids()),
	)
}

func joinKids(kids []string) string {
	if len(kids) == 0 {
		return "nothing"
	}
	out := kids[0]
	for _, kid := range kids[1:] {
		out += kidSep + kid
	}
	return out
}

func (k *Key) PublicJWK() JWK {
	out := JWK{
		Kid: k.ID,
		Use: useSignature,
		Alg: string(k.Alg),
	}

	if k.rsaKey != nil {
		out.Kty = keyTypeRSA
		out.N = b64(k.rsaKey.N.Bytes())
		out.E = b64(exponentBytes(k.rsaKey.E))
		return out
	}

	name, size := curveShape(k.ecKey.Curve)
	x, y := coordinates(&k.ecKey.PublicKey, size)

	out.Kty = keyTypeEC
	out.Crv = name
	out.X = b64(x)
	out.Y = b64(y)

	return out
}

func (j JWK) RSAPublicKey() (*rsa.PublicKey, error) {
	if j.N == "" || j.E == "" {
		return nil, fmt.Errorf(errIncompleteJWK, ErrNoSuchKey, j.Kid, "n and e")
	}

	n, err := decodeBigInt(j.N)
	if err != nil {
		return nil, err
	}

	e, err := decodeBigInt(j.E)
	if err != nil {
		return nil, err
	}

	if n.Sign() <= 0 || !e.IsInt64() || e.Int64() < 3 ||
		e.Int64() > math.MaxInt32 {
		return nil, fmt.Errorf(errUnusableJWK, ErrNoSuchKey, j.Kid)
	}

	return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
}

func (j JWK) ECPublicKey() (*ecdsa.PublicKey, error) {
	if j.Crv != curveP256 {
		return nil, fmt.Errorf(
			errUnsupportedCurve,
			ErrNoSuchKey,
			j.Kid,
			j.Crv,
			curveP256,
		)
	}

	if j.X == "" || j.Y == "" {
		return nil, fmt.Errorf(errIncompleteJWK, ErrNoSuchKey, j.Kid, "x and y")
	}

	x, err := decodeBigInt(j.X)
	if err != nil {
		return nil, err
	}

	y, err := decodeBigInt(j.Y)
	if err != nil {
		return nil, err
	}

	if !p256().IsOnCurve(x, y) {
		return nil, fmt.Errorf(errUnusableJWK, ErrNoSuchKey, j.Kid)
	}

	return &ecdsa.PublicKey{Curve: p256(), X: x, Y: y}, nil
}

func decodeBigInt(encoded string) (*big.Int, error) {
	raw, err := decodeSegment(encoded)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(raw), nil
}

func (s JWKSet) Encode() ([]byte, error) {
	return json.Marshal(s)
}

func ParseJWKSet(raw []byte) (JWKSet, error) {
	var set JWKSet
	if err := json.Unmarshal(raw, &set); err != nil {
		return JWKSet{}, err
	}
	return set, nil
}

func bigFromBytes(raw []byte) *big.Int {
	return new(big.Int).SetBytes(raw)
}

const UseSignature = useSignature
