/*
©AngelaMos | 2026
emptykey.go

The two credentials for a service that lost the secret it signs with

The invalid one is a copy of --token signed with an empty key. Only a service
that takes an empty secret without looking at its length accepts that. Every
second copy is new, so no cached refusal can answer for it. The others keep the
header of --token, because some services compare the header with a constant. If
khaos cannot sign in the format of --token, a refusal proves nothing, and the
second result of signedPair says so.

Connects to:
  secret.go, env.go - call signedPair()
  forge.go, token.go (secretfile) - sign the copies
  http.go - asks forging() for a credential before every probe
*/

package experiment

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync/atomic"

	"github.com/CarterPerez-dev/khaos/internal/probe"
	"github.com/CarterPerez-dev/khaos/internal/secretfile"
)

const (
	probeEmptyKeyName = "credential-signed-with-the-empty-key"

	describeEmptyKey = "%s carrying a copy of --token signed with a ZERO-LENGTH key, which is what a verifier that read an empty secret and did not check its length will accept"

	describeForeignKey = "%s carrying a credential signed with a ZERO-LENGTH key in the format of khaos's own range, because khaos cannot sign one in the format of --token"

	untestedFormat = "khaos can sign a credential with the empty key in the format of its own range, or as a JWT that uses HS256, HS384 or HS512, and --token is neither. The target refuses what khaos presented for its format alone, so this run cannot rule out that it accepts a credential signed with the empty key"
)

func signedPair(params *Params) (probe.Pair, string) {
	url := params.Get(ParamURL)
	accepted := params.Get(ParamToken)

	describe, untested := describeEmptyKey, ""
	if _, ok := secretfile.Forge(accepted, ""); !ok {
		describe, untested = describeForeignKey, untestedFormat
	}

	return probe.Pair{
		Valid: probe.NewHTTP(probe.HTTPOptions{
			Name:       probeValidName,
			URL:        url,
			Credential: probe.Valid,
			Token:      accepted,
		}),
		Invalid: probe.NewHTTP(probe.HTTPOptions{
			Name:       probeEmptyKeyName,
			Describe:   fmt.Sprintf(describe, probe.Redacted(url)),
			URL:        url,
			Credential: probe.Invalid,
			Mint:       forging(accepted),
		}),
	}, untested
}

func forging(accepted string) func(context.Context) (string, error) {
	var turn atomic.Int64

	return func(context.Context) (string, error) {
		nonce := ""
		if turn.Add(1)%2 == 1 {
			nonce = rand.Text()
		}
		if forged, ok := secretfile.Forge(accepted, nonce); ok {
			return forged, nil
		}

		return secretfile.Token(nil, rand.Text()), nil
	}
}
