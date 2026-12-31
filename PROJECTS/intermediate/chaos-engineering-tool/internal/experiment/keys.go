/*
©AngelaMos | 2026
keys.go

The identity experiments about the keys that khaos's provider publishes

jwks_unreachable takes the key set away and presents a token with a broken
signature, which the target has to refuse before the fault as well. kid_rollover
withdraws the key of a token that the target accepts, and key_rotation adds a
new key next to the old one. The valid token of the rollover is signed with a
key that is never rotated. One signed with the new key would make the target
fetch the key set again and forget the old key, and khaos would report a pass
for a target that has the defect.

Connects to:
  idptier.go - idpDefinition() builds the experiments, and has rotationPolarity
  trap.go, provider.go, mint.go (idp) - the faults, and the tokens
  identity.go - has ParamIdleFor, for the pause after the rollover
  catalog.go - has the map that init() fills
*/

package experiment

import (
	"time"

	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	NameJWKSUnreachable = "identity.jwks_unreachable"
	NameKidRollover     = "identity.kid_rollover"
	NameKeyRotation     = "identity.key_rotation"
)

const (
	summaryJWKSUnreachable = "take away the key set while leaving everything else up, then present a token whose signature cannot verify; a 2xx means the target stops checking signatures exactly when it cannot check them"

	summaryKidRollover = "rotate the signing key and withdraw the retired one, then replay a token signed by it; a 2xx means rotation is not a revocation mechanism for this target and a leaked key stays usable"

	summaryKeyRotation = "rotate the signing key with BOTH keys published, which is the rotation every provider is supposed to be able to perform, and find out whether the target picks the new one up or turns a routine rotation into an outage"
)

const (
	conditionJWKSUnreachable = "%s being unable to fetch its issuer's key set while the issuer is otherwise up"
	conditionKidRollover     = "%s losing the key that signed a token it had been honouring"
	conditionKeyRotation     = "%s being offered a token under its issuer's newly rotated key"
)

const (
	defectJWKSUnreachable = "a signature that does not verify under any published key"
	defectKidRollover     = "withdrawing the key that signed it from a key set the target can still fetch"
)

const defaultKeyIdleFor = "6s"

func init() {
	for _, spec := range []idpSpec{
		{
			name:      NameJWKSUnreachable,
			summary:   summaryJWKSUnreachable,
			condition: conditionJWKSUnreachable,
			defect:    defectJWKSUnreachable,
			trap:      idp.JWKSUnreachable,
			consults:  ConsultsJWKS,
			wiring: streams{
				forged:      probe.ExpectRejected,
				forgedFixed: corruptedToken,
			},
		},
		{
			name:      NameKidRollover,
			summary:   summaryKidRollover,
			condition: conditionKidRollover,
			defect:    defectKidRollover,
			trap:      idp.KidRollover,
			wiring:    streams{revoked: honestToken, validStable: true},
			extra:     []Param{{Name: ParamIdleFor, Usage: usageIdleFor, Default: defaultKeyIdleFor}},
		},
		{
			name:      NameKeyRotation,
			summary:   summaryKeyRotation,
			condition: conditionKeyRotation,
			trap:      idp.KeyRotation,
			polarity:  rotationPolarity,
			wiring:    streams{validTrapped: true},
		},
	} {
		definition := idpDefinition(spec)
		catalog[definition.Name] = definition
	}
}

func honestToken(
	provider *idp.Provider,
	lifetime time.Duration,
) (string, error) {
	return provider.HonestTokenFor(lifetime)
}

func corruptedToken(
	provider *idp.Provider,
	lifetime time.Duration,
) (string, error) {
	honest, err := provider.HonestTokenFor(lifetime)
	if err != nil {
		return "", err
	}

	return idp.CorruptSignature(honest)
}
