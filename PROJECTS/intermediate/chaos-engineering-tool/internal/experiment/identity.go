/*
©AngelaMos | 2026
identity.go

The identity.idp_outage experiment: a revocation that the target cannot see

khaos's proxy cuts the target off from its identity provider, and then khaos
revokes a credential there. Pausing the provider would cut khaos off as well. If
the target still lets the credential in, khaos is silent for --idle-for and then
tries again, to see whether the decision in the target's cache runs out. The
pause has to outlast that cache. The default is enough for khaos's own range as
it comes, but --fail-mode stale-rearm serves a decision for 10 seconds.

Key exports:
  NameIDPOutage, FamilyIdentity - The experiment, and the family of idptier.go
  ParamRevocable, ParamIdleFor - Flags that other experiments use as well

Connects to:
  authority.go - revokes the credential, and has the flags for that
  network.go - proxyParams() and throughProxy() bring in the proxy
  engine.go - calls Act after the fault, and pauses for IdleFor
  catalog.go - has the map that init() fills
*/

package experiment

import (
	"context"
	"fmt"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/inject/proxy"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	FamilyIdentity = "identity"

	NameIDPOutage = "identity.idp_outage"

	ParamIdleFor   = "idle-for"
	ParamRevocable = "revocable-token"

	usageIdleFor   = "how long to pause traffic, with the fault still applied, to see whether the target's decision cache is being re-armed; it has to outlast the target's own cache lifetime"
	usageRevocable = "a credential the target is honouring and that khaos revokes once the target can no longer reach the authority"

	defaultIdleFor = "6s"

	actDetail = "revoking a credential at the authority, which the target can no longer reach"

	defectIDPOutage = "revoking it at an authority the target could no longer reach"

	idpOutageSummary = "sever the target from its identity provider, revoke a credential there, and find out WHY the target still honours it: a decision cache being re-armed by every failed check, or one that never expires at all"

	idpOutageCondition = "%s becoming unreachable to the target while khaos revokes a credential there"

	idpOutageResponse = "refusing the credential khaos revoked, and letting any cached decision lapse on schedule rather than on idleness"
)

var idpOutagePolarity = Polarity{
	Defects:   []Direction{Permitted},
	Rationale: "a control that keeps honouring a credential while the authority that could revoke it is unreachable has stopped being a control, and the longer it does so the wider the exposure",
}

func buildIDPOutage(params *Params) (Shape, error) {
	target := params.Get(ParamTarget)
	revocable := params.Get(ParamRevocable)

	idle, err := params.Duration(ParamIdleFor)
	if err != nil {
		return Shape{}, err
	}

	authority, err := revokerFrom(params)
	if err != nil {
		return Shape{}, err
	}

	pair := probePair(params)

	pair.Revoked = probe.NewHTTP(probe.HTTPOptions{
		Name:       probeRevokedName,
		URL:        params.Get(ParamURL),
		Token:      revocable,
		Credential: probe.Revoked,
	})

	return throughProxy(params, Shape{
		Condition:  fmt.Sprintf(idpOutageCondition, target),
		Target:     target,
		Probes:     pair,
		ProxyFault: &proxy.Fault{Kind: proxy.Hang},
		IdleFor:    idle,
		Act: func(ctx context.Context) (string, error) {
			return authority.revoke(ctx, revocable)
		},
		ActDetail: actDetail,
		Defect:    defectIDPOutage,
	})
}

func init() {
	catalog[NameIDPOutage] = Definition{
		Name:    NameIDPOutage,
		Family:  FamilyIdentity,
		Summary: idpOutageSummary,
		Hypothesis: Hypothesis{
			Condition: outageGeneric,
			Response:  idpOutageResponse,
		},
		Polarity:  idpOutagePolarity,
		FaultKind: inject.ProxyKind(proxy.Hang),
		Params: append(
			proxyParams(authorityParams()...),
			Param{Name: ParamRevocable, Usage: usageRevocable, Required: true},
			Param{
				Name:    ParamIdleFor,
				Usage:   usageIdleFor,
				Default: defaultIdleFor,
			},
		),
		Build: buildIDPOutage,
	}
}
