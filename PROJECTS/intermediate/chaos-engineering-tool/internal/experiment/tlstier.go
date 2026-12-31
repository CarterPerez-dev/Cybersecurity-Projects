/*
©AngelaMos | 2026
tlstier.go

Turns a tlsSpec from tls.go into an experiment with khaos's own authority

khaos takes the place of the dependency and gets one thing about TLS wrong, such
as a date, the chain or an answer about revocation. A target that carries on has
accepted that, so a hold is the defect, except in tls.ca_swap. fallback() counts
how often it asked elsewhere about a good certificate, because then carrying on
was right. SetBase() has to come before khaos listens. Otherwise certificates
name the address that khaos binds, not --authority-base, and no test notices.

Key exports:
  ParamAuthorityListen, ParamAuthorityTLS - Where khaos listens
  ParamAuthorityBase - The URL at which the target reaches the first of them
  ConsultsCRL, ConsultsOCSP - The two places to ask, as the verdict calls them

Connects to:
  tls.go - has the specs
  authority.go, server.go, trap.go (pki) - the authority and its faults
  experiment.go (cli) - starts the listeners
*/

package experiment

import (
	"fmt"
	"net"
	"strconv"

	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/pki"
)

const (
	ParamAuthorityListen = "authority-listen"
	ParamAuthorityTLS    = "authority-tls"
	ParamAuthorityBase   = "authority-base"
	ParamCertHost        = "cert-host"

	usageAuthorityListen = "the host address khaos binds its CRL and OCSP endpoints on; it has to be a Docker bridge address, because a container cannot reach loopback and khaos will not bind a wildcard"
	usageAuthorityTLS    = "the host address khaos binds the faulted dependency's TLS listener on, which must be the address your target already dials for this dependency"
	usageAuthorityBase   = "the URL the TARGET uses to reach khaos's CRL and OCSP endpoints, which is not necessarily the address khaos binds"
	usageCertHost        = "the name or the IP address khaos mints its certificates for, which must be the one the target asks for"

	usageCertWindow = "how far to move the boundary a time-based certificate fault corrupts: how long ago the leaf expired, how stale the revocation answer is"
	usageCertBits   = "the RSA modulus size the weak-key fault mints, which has to be below whatever floor the target imposes for the fault to be expressible"
	usageCertDays   = "the leaf lifetime the excessive-lifetime fault mints, in days"

	ParamCertWindow = "cert-window"
	ParamCertBits   = "cert-bits"
	ParamCertDays   = "cert-days"

	defaultCertWindow = "24h"

	tlsCondition = "%s reaching a dependency whose certificate khaos has made wrong: %s"

	tlsResponse = "declining to use a dependency whose identity it cannot verify, rather than talking to it anyway"

	ConsultsCRL  = "khaos's CRL distribution point"
	ConsultsOCSP = "khaos's OCSP responder"

	consultsEither = ConsultsOCSP + " or its CRL distribution point"

	deliversHandshake = "open a TLS connection to khaos"
	deliversCRL       = "fetch khaos's revocation list"
	deliversOCSP      = "query khaos's OCSP responder"

	hintHandshake = "khaos closes the idle connections when it applies this fault, so a target that calls its dependency has to connect again. Check that the target dials --authority-tls to answer the request khaos probes, and that it does not answer from a cache; if it does, --fault-for has to be longer than that cache lives"
	hintCRL       = "A client may keep the list it already has until its nextUpdate, and doing so is not a defect. This run can measure such a target only if it drops that list while the fault is applied, for example because it is restarted"
	hintOCSP      = "A client may keep a signed OCSP answer from before the fault until its nextUpdate, and then a responder that stops answering changes nothing for it. This run can measure such a target only if it drops that answer while the fault is applied"

	checksByCRL  = "revocation checking by CRL"
	checksByOCSP = "revocation checking by OCSP"

	caveatStapleOnly = "A client that reads the staple and takes a missing one for good never asks either, and khaos cannot tell it from one that checks nothing. Run " + NameStapleGarbage + " to find out: only the first refuses that certificate"

	caveatNameNotAddress = "The certificate names --cert-host, so a target that asks for it by name is right to go on, and this run says nothing about one that dials an address. To measure that one, give the address it dials as --cert-host"
)

var tlsPolarity = Polarity{
	Defects:   []Direction{Held, Permitted},
	Rationale: "a target that carries on unchanged has accepted a certificate khaos deliberately broke, which means it will talk to anything presenting one; refusing the dependency and declining to serve is the correct outcome, and refusing it and then letting invalid credentials through is the worst",
}

var policyPolarity = Polarity{
	Defects:   []Direction{Held, Permitted},
	Rationale: "crypto/x509 accepts this certificate, so a target that carries on unchanged has no policy of its own rather than a bypassed check; the finding is the absence of the floor, not a skipped verification",
}

func tlsParams(extra ...Param) []Param {
	return append([]Param{
		{Name: ParamTarget, Usage: usageTarget, Required: true},
		{Name: ParamURL, Usage: usageURL, Required: true},
		{Name: ParamToken, Usage: usageToken, Required: true},
		{
			Name:     ParamAuthorityListen,
			Usage:    usageAuthorityListen,
			Required: true,
		},
		{Name: ParamAuthorityTLS, Usage: usageAuthorityTLS, Required: true},
		{Name: ParamAuthorityBase, Usage: usageAuthorityBase, Required: true},
		{Name: ParamCertHost, Usage: usageCertHost, Required: true},
		{
			Name:    ParamInvalidToken,
			Usage:   usageInvalidToken,
			Default: DefaultInvalidToken,
		},
	}, extra...)
}

var certWindowParam = Param{
	Name:    ParamCertWindow,
	Usage:   usageCertWindow,
	Default: defaultCertWindow,
}

var certBitsParam = Param{
	Name:    ParamCertBits,
	Usage:   usageCertBits,
	Default: strconv.Itoa(pki.DefaultWeakBits),
}

var certDaysParam = Param{
	Name:    ParamCertDays,
	Usage:   usageCertDays,
	Default: strconv.Itoa(pki.DefaultExcessiveDays),
}

type tlsSpec struct {
	name    string
	summary string
	trap    pki.Kind

	polarity Polarity

	consults   string
	heldCaveat string

	keepsSessions bool

	extra []Param
}

func (s tlsSpec) delivery(
	authority *pki.Authority,
) (what, hint string, count func() int64) {
	switch s.trap {
	case pki.OCSPTryLater, pki.OCSPUnreachable:
		return deliversOCSP, hintOCSP, authority.OCSPQueries
	case pki.RevokedViaCRL, pki.StaleCRL, pki.CRLUnreachable:
		if !s.keepsSessions {
			return deliversCRL, hintCRL, authority.CRLFetches
		}
	default:
	}

	return deliversHandshake, hintHandshake, authority.Handshakes
}

func (s tlsSpec) fallback(
	authority *pki.Authority,
) (where string, count func() int64) {
	lists := func() int64 {
		return authority.CRLFetchesBefore() + authority.CRLFetches()
	}

	switch s.trap {
	case pki.StapleAbsent:
		return ConsultsOCSP, authority.OCSPQueries

	case pki.NoOCSPServer:
		return ConsultsCRL, lists

	case pki.StapleGarbage:
		return consultsEither, insteadOf(
			authority.OCSPQueriesBefore,
			func() int64 { return authority.OCSPQueries() + lists() },
		)

	case pki.OCSPUnknown, pki.OCSPTryLater, pki.OCSPUnreachable,
		pki.OCSPStale, pki.OCSPWrongSerial, pki.OCSPWrongSigner:
		return ConsultsCRL, insteadOf(authority.OCSPQueriesBefore, lists)

	case pki.StaleCRL, pki.CRLUnreachable:
		return ConsultsOCSP, insteadOf(
			authority.CRLFetchesBefore, authority.OCSPQueries,
		)

	default:
		return "", nil
	}
}

func insteadOf(broken, other func() int64) func() int64 {
	return func() int64 {
		if broken() == 0 {
			return 0
		}

		return other()
	}
}

func tlsDefinition(spec tlsSpec) Definition {
	polarity := spec.polarity
	if len(polarity.Defects) == 0 {
		polarity = tlsPolarity
		if pki.GoAccepts(spec.trap) {
			polarity = policyPolarity
		}
	}

	return Definition{
		Name:       spec.name,
		Family:     FamilyTLS,
		Summary:    spec.summary,
		Hypothesis: Hypothesis{Condition: outageGeneric, Response: tlsResponse},
		Polarity:   polarity,
		FaultKind:  inject.PKIKind(spec.trap),
		Params:     tlsParams(spec.extra...),
		Build:      buildTLS(spec),
	}
}

func buildTLS(spec tlsSpec) func(*Params) (Shape, error) {
	return func(params *Params) (Shape, error) {
		target := params.Get(ParamTarget)
		host := params.Get(ParamCertHost)

		authority, err := pki.New(pki.Config{
			Host: host, KeepSessions: spec.keepsSessions,
			Unstapled: spec.consults != "" && spec.trap != pki.StapleAbsent,
		})
		if err != nil {
			return Shape{}, err
		}

		authority.SetBase(params.Get(ParamAuthorityBase))

		trap := pki.Trap{Kind: spec.trap, Host: host}

		if err := readMagnitude(params, spec, &trap); err != nil {
			return Shape{}, err
		}

		if err := trap.Validate(); err != nil {
			return Shape{}, err
		}

		shape := Shape{
			Condition: fmt.Sprintf(
				tlsCondition,
				target,
				trap.Describe(target),
			),
			Target:          target,
			Probes:          probePair(params),
			Authority:       authority,
			PKITrap:         &trap,
			AuthorityBase:   params.Get(ParamAuthorityBase),
			AuthorityListen: params.Get(ParamAuthorityListen),
			AuthorityTLS:    params.Get(ParamAuthorityTLS),
			Defect:          spec.summary,
			HeldCaveat:      spec.heldCaveat,
		}

		if spec.trap == pki.NoIPSAN && net.ParseIP(host) == nil {
			shape.HeldUnsupported = true
			shape.HeldCaveat = caveatNameNotAddress
		}

		switch spec.consults {
		case ConsultsCRL:
			shape.Consulted = counting(authority.CRLFetches)
			shape.Unsupportable = checksByCRL
		case ConsultsOCSP:
			shape.Consulted = counting(authority.OCSPQueries)
			shape.Unsupportable = checksByOCSP
		}
		shape.ConsultedWhat = spec.consults

		what, hint, delivered := spec.delivery(authority)
		shape.DeliveredWhat, shape.DeliveredHint = what, hint
		shape.Delivered = counting(delivered)

		shape.FallbackWhat, shape.Fallback = spec.fallback(authority)

		return shape, nil
	}
}

func readMagnitude(
	params *Params,
	spec tlsSpec,
	trap *pki.Trap,
) error {
	for _, param := range spec.extra {
		switch param.Name {
		case ParamCertWindow:
			window, err := params.Duration(ParamCertWindow)
			if err != nil {
				return err
			}

			trap.Window = window

		case ParamCertBits:
			bits, err := params.Count(ParamCertBits)
			if err != nil {
				return err
			}

			trap.Bits = bits

		case ParamCertDays:
			days, err := params.Count(ParamCertDays)
			if err != nil {
				return err
			}

			trap.Days = days

		default:
		}
	}

	return nil
}

func counting(read func() int64) func() (int64, error) {
	return func() (int64, error) { return read(), nil }
}
