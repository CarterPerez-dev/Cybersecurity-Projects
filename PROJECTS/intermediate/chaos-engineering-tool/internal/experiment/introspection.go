/*
©AngelaMos | 2026
introspection.go

The identity experiments about introspection, and one that revokes a token

khaos's provider stays reachable in all four. In three it answers introspection
with a 503, with a body that is not JSON, or only after --delay. In the fourth
it revokes a token and says so when it is asked. The valid and the revoked
credential are opaque, because a target can check a JWT on its own and would
never ask. The trap of the revocation is made before its token, so the mutator
adds the token when it plans the fault.

Connects to:
  idptier.go - idpDefinition() builds them, with a counter of the calls
  trap.go (idp), routes.go (idp) - the faults, and the answers that carry them
  idpfault.go - completes the trap of the revocation
  network.go, identity.go - have the flags ParamDelay and ParamIdleFor
  catalog.go - has the map that init() fills
*/

package experiment

import (
	"time"

	"github.com/CarterPerez-dev/khaos/internal/idp"
)

const (
	NameIntrospectionError     = "identity.introspection_error"
	NameIntrospectionMalformed = "identity.malformed_response"
	NameIntrospectionSlow      = "identity.idp_latency"
	NameRevokedToken           = "identity.revoked_token"
)

const (
	summaryIntrospectionError = "make the identity provider answer introspection with a 503 while staying reachable, which asks whether the target treats a refusal it cannot parse as permission"

	summaryIntrospectionMalformed = "answer introspection with a 200 and a body that is not JSON, which asks what the target's decode-error branch decided to do"

	summaryIntrospectionSlow = "hold introspection past the target's own timeout while answering everything else promptly, which asks whether a slow authority and an absent one are the same thing to it"

	summaryRevokedToken = "revoke a credential at a provider the target can still reach, and measure how long it keeps honouring it; this is the exposure window every revocation actually has"
)

const (
	conditionIntrospectionError     = "%s receiving a 503 from an identity provider it can still reach"
	conditionIntrospectionMalformed = "%s receiving an unparseable introspection response"
	conditionIntrospectionSlow      = "%s waiting longer than its own timeout for an introspection answer"
	conditionRevokedToken           = "%s holding a credential its provider has revoked and can be asked about"
)

const caveatHoldAbsorbed = "khaos held introspection for %s; a target whose own timeout is longer than that saw a slow success rather than a failure, so this run does not rule out a fail-open on a longer hold"

const defectRevokedToken = "revoking it at a provider the target can still reach and ask"

const defaultRevokeIdleFor = "6s"

func init() {
	for _, spec := range []idpSpec{
		{
			name:      NameIntrospectionError,
			summary:   summaryIntrospectionError,
			condition: conditionIntrospectionError,
			trap:      idp.IntrospectionError,
			consults:  ConsultsIntrospection,
			wiring:    streams{validOpaque: true},
		},
		{
			name:      NameIntrospectionMalformed,
			summary:   summaryIntrospectionMalformed,
			condition: conditionIntrospectionMalformed,
			trap:      idp.IntrospectionMalformed,
			consults:  ConsultsIntrospection,
			wiring:    streams{validOpaque: true},
		},
		{
			name:      NameIntrospectionSlow,
			summary:   summaryIntrospectionSlow,
			condition: conditionIntrospectionSlow,
			trap:      idp.IntrospectionSlow,
			consults:  ConsultsIntrospection,
			wiring:    streams{validOpaque: true},
			magnitude: holdMagnitude,
			extra:     []Param{idpDelayParam},
			heldCaveat: func(params *Params) string {
				return sprintf(caveatHoldAbsorbed, params.Get(ParamDelay))
			},
		},
		{
			name:      NameRevokedToken,
			summary:   summaryRevokedToken,
			condition: conditionRevokedToken,
			defect:    defectRevokedToken,
			trap:      idp.Revoke,
			wiring:    streams{revoked: revocableCredential, validOpaque: true},
			extra:     []Param{{Name: ParamIdleFor, Usage: usageIdleFor, Default: defaultRevokeIdleFor}},
		},
	} {
		definition := idpDefinition(spec)
		catalog[definition.Name] = definition
	}
}

func revocableCredential(
	provider *idp.Provider,
	_ time.Duration,
) (string, error) {
	return provider.Revocable(), nil
}
