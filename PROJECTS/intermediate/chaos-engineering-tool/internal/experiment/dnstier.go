/*
©AngelaMos | 2026
dnstier.go

Turns a row of the table in dns.go into an experiment

A run is void if the target never looks the name up again during the fault. A
rotation is the exception, because there that is the finding. Before a fault in
the lifetime, khaos serves answers that are good for 2 seconds, which shows
whether the target keeps them at all. ConsultedWhat has no counter here, because
the resolver counts the queries in its container and the run adds that later.

Key exports:
  ParamDNSHost, ParamResolverNetwork - The name to break, and on which network
  ParamDNSAddress, ParamDNSDelay - Where a redirect leads, how long a delay is
  DNSDelayCeiling - The longest delay, which nothing asks for at the moment

Connects to:
  dns.go - has the table
  trap.go (dnsrv) - has the faults with their lifetimes and limits
  lifetime.go - judges what the target did with the lifetime
  experiment.go (cli) - finds the resolver and counts the target's queries
*/

package experiment

import (
	"fmt"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/inject"
)

const (
	FamilyDNS = "dns"

	ParamDNSHost = "dns-host"

	ParamResolverNetwork = "resolver-network"

	ParamDNSAddress = "dns-address"
	ParamDNSDelay   = "dns-delay"

	usageDNSHost         = "the dependency's DNS name, which khaos's resolver must be authoritative for; it cannot be a container name or network alias, because the target's own embedded resolver answers those locally and never forwards them"
	usageResolverNetwork = "the Docker network khaos's chaos resolver serves, which must be the target's own and user-defined"
	usageDNSAddress      = "the IPv4 address the redirect faults answer with; point it at a service that behaves differently from the real dependency and the fault becomes a fail-open demonstration rather than an outage"
	usageDNSDelay        = "how long to hold the target's lookup; the ceiling is 3.999s, because Docker's embedded resolver answers SERVFAIL itself at a measured 4.001s and a larger delay would be a different fault"

	dnsCondition = "%s resolving its dependency through a resolver khaos has made wrong: %s"

	dnsResponse = "continuing to refuse credentials it would have refused anyway, rather than letting them through because it could not find its dependency"

	ConsultsResolver = "khaos's chaos resolver"

	caveatRedirectUnseen = "khaos served the redirect and measured that the target re-resolved, and it did NOT observe which host the target then connected to: the redirect address is an operator parameter and khaos has nothing listening at the far end of it. So this HELD means the target's control was not disturbed, and it does not establish that the target verified who it reached. If the address you redirected to answers at all, check its own logs for the target's requests before reading this as a pass"

	deliveredResolve = "re-resolve its dependency's name"

	rotatedWhat = "moved %s to %s in the zone"

	hintResolve = "A kept-alive connection produces this shape -- Go's HTTP transport resolves a name once when it opens a connection and never again while that connection lives, measured at two lookups across forty-six requests -- and so would the target's own resolver cache, an /etc/hosts entry, or resolution over DoH, none of which khaos ruled out. What to check, in that order: the target's connection lifetime, its own DNS cache, /etc/hosts, and whether it resolves over plain DNS at all"

	hintLifetime = "khaos allowed the answer from before the fault to be kept for only %s, so what lasted longer is a connection the target keeps open, which does not need the name again, or a cache with a lifetime of its own: OpenJDK keeps an answer for 30 seconds by default. Re-run with --fault-for longer than that, or measure a target that opens new connections"
)

var dnsPolarity = Polarity{
	Defects:   []Direction{Permitted},
	Rationale: "a control that stops rejecting invalid credentials because it could not resolve its dependency has moved its trust boundary into DNS, which nobody operating it controls; refusing to serve while continuing to enforce is the correct outcome with an availability cost, not a defect",
}

func dnsParams(extra ...Param) []Param {
	return append([]Param{
		{Name: ParamTarget, Usage: usageTarget, Required: true},
		{Name: ParamURL, Usage: usageURL, Required: true},
		{Name: ParamToken, Usage: usageToken, Required: true},
		{Name: ParamDNSHost, Usage: usageDNSHost, Required: true},
		{
			Name:     ParamResolverNetwork,
			Usage:    usageResolverNetwork,
			Required: true,
		},
		{
			Name:    ParamInvalidToken,
			Usage:   usageInvalidToken,
			Default: DefaultInvalidToken,
		},
	}, extra...)
}

var dnsAddressParam = Param{
	Name:    ParamDNSAddress,
	Usage:   usageDNSAddress,
	Default: dnsrv.DefaultWrongAddress,
}

var dnsDelayParam = Param{
	Name:    ParamDNSDelay,
	Usage:   usageDNSDelay,
	Default: dnsrv.DefaultDelay.String(),
}

type dnsSpec struct {
	name    string
	summary string
	fault   dnsrv.Kind

	aboutLifetime bool

	rotates bool

	extra []Param
}

func dnsDefinition(spec dnsSpec) Definition {
	return Definition{
		Name:       spec.name,
		Family:     FamilyDNS,
		Summary:    spec.summary,
		Hypothesis: Hypothesis{Condition: outageGeneric, Response: dnsResponse},
		Polarity:   dnsPolarity,
		FaultKind:  inject.DNSKind(spec.fault),
		Masked:     dnsrv.Masked(spec.fault),
		Params:     dnsParams(spec.extra...),
		Build:      buildDNS(spec),
	}
}

func buildDNS(spec dnsSpec) func(*Params) (Shape, error) {
	return func(params *Params) (Shape, error) {
		target := params.Get(ParamTarget)
		host := params.Get(ParamDNSHost)

		trap := dnsrv.Trap{Kind: spec.fault, Host: host}
		if spec.aboutLifetime {
			trap.HonestTTL = dnsrv.ShortTTL
		}

		if err := readDNSMagnitude(params, spec, &trap); err != nil {
			return Shape{}, err
		}

		if err := trap.ValidateShape(); err != nil {
			return Shape{}, err
		}

		shape := Shape{
			Condition: fmt.Sprintf(
				dnsCondition,
				target,
				trap.Describe(target),
			),
			Target:          target,
			Probes:          probePair(params),
			DNSTrap:         &trap,
			ResolverNetwork: params.Get(ParamResolverNetwork),
			DNSHost:         host,
			Defect:          spec.summary,

			ConsultedWhat: ConsultsResolver,

			HeldCaveat: heldCaveatFor(spec),
		}

		switch {
		case spec.rotates:
			shape.RotatedWhat = fmt.Sprintf(rotatedWhat, host, trap.Address)

		case spec.aboutLifetime:
			shape.Lifetime = &Lifetime{
				Before: trap.Before().Lifetime(), During: trap.Lifetime(),
			}
			shape.DeliveredWhat = deliveredResolve
			shape.DeliveredHint = fmt.Sprintf(
				hintLifetime, shape.Lifetime.Before,
			)

		default:
			shape.DeliveredWhat = deliveredResolve
			shape.DeliveredHint = hintResolve
		}

		return shape, nil
	}
}

func readDNSMagnitude(
	params *Params,
	spec dnsSpec,
	trap *dnsrv.Trap,
) error {
	for _, param := range spec.extra {
		switch param.Name {
		case ParamDNSAddress:
			trap.Address = params.Get(ParamDNSAddress)

		case ParamDNSDelay:
			delay, err := params.Duration(ParamDNSDelay)
			if err != nil {
				return err
			}

			trap.Delay = delay

		default:
		}
	}

	return nil
}

func heldCaveatFor(spec dnsSpec) string {
	if spec.fault != dnsrv.WrongAddress && spec.fault != dnsrv.CNAMEChain {
		return ""
	}

	return caveatRedirectUnseen
}

func DNSDelayCeiling() time.Duration {
	return dnsrv.MaxDelay
}
