// ©AngelaMos | 2026
// emptykey.go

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

// signedPair is the credential the target accepts and a forgery of it that only
// a verifier with an empty key would accept. The second result is why refusing
// that forgery proves nothing, and is empty when it does.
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

// forging signs with the EMPTY key every time, which is the one thing that must
// not vary, and makes every second credential a new one so that a cached refusal
// cannot answer for it. The others are the only kind a verifier that compares
// the header with a constant will look at.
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
