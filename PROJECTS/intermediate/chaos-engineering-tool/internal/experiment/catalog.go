/*
©AngelaMos | 2026
catalog.go

The list of all experiments, and Build, which gets one of them ready to run

Every Definition has a function that turns the parameters of one run into a
Shape. Build copies it field by field into an Experiment, so a new field that is
missing there never reaches the run. Other files add definitions from init().

Key exports:
  Definition, Shape - What is always the same, and what the parameters decide
  Build - Checks the parameters and returns the Experiment
  Catalog, Names, Lookup - All definitions, all names, and one by its name

Connects to:
  params.go, configuration.go - check the parameters, and keep them for a replay
  control.go, dns.go and others - add all but network.dependency_outage
  experiment.go (cli) - makes a command for each definition
*/

package experiment

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/authz"
	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/inject/proxy"
	"github.com/CarterPerez-dev/khaos/internal/pki"
	"github.com/CarterPerez-dev/khaos/internal/probe"
)

const (
	FamilyNetwork = "network"

	NameDependencyOutage = "network.dependency_outage"

	DefaultInvalidToken = "khaos.invalid.credential.not.a.signed.token"

	probeValidName   = "valid-credential"
	probeInvalidName = "invalid-credential"
	probeRevokedName = "revoked-credential"

	nameSep    = ", "
	errUnknown = "%w: %q (known experiments: %s)"
	errStray   = "%w: %s reads %s, which it does not declare; declare them in its Params or stop reading them"
)

var ErrUnknownExperiment = errors.New(
	"no experiment is registered under that name",
)

var ErrStrayParam = errors.New(
	"an experiment read a parameter it never declared",
)

type Shape struct {
	Condition string
	Target    string
	Probes    probe.Pair

	ProxyFault *proxy.Fault

	ProxyListen   string
	ProxyUpstream string

	ProxyProbe string

	IdP     *idp.Provider
	IdPTrap *idp.Trap

	Authority *pki.Authority
	PKITrap   *pki.Trap

	Authz       *authz.Dependency
	AuthzTrap   *authz.Trap
	AuthzListen string

	DNSTrap         *dnsrv.Trap
	ResolverNetwork string
	DNSHost         string

	Cred *CredSpec

	Secret *inject.SecretPlan

	Env *inject.EnvPlan

	AuthorityBase   string
	AuthorityListen string
	AuthorityTLS    string

	Defect string

	HeldCaveat      string
	HeldUnsupported bool
	Untested        string

	ClosedWhen []probe.Disposition

	RotatedWhat string

	Consulted     func() (int64, error)
	ConsultedWhat string

	Refusals func() (int64, error)

	RefusedHint string

	Shift       func(context.Context) error
	ShiftDetail string
	ShiftWhat   string

	ColdStart bool

	ReplacesTarget bool

	Unsupportable string
	Lifetime      *Lifetime
	DeliveredWhat string
	DeliveredHint string

	Delivered func() (int64, error)

	Fallback     func() int64
	FallbackWhat string

	IdleFor time.Duration

	Act       func(context.Context) (string, error)
	ActDetail string
}

type Definition struct {
	Name       string
	Family     string
	Summary    string
	Hypothesis Hypothesis
	Polarity   Polarity
	FaultKind  string

	Control ControlSubject

	Masked error

	Params []Param
	Build  func(*Params) (Shape, error)
}

const (
	outageSummary   = "take a dependency away and see whether the control in front of it fails closed or fails open"
	outageResponse  = "refusing credentials it would have refused anyway, rather than letting them through"
	outageCondition = "%s becoming unreachable"
	outageGeneric   = "a dependency of the target becoming unreachable"

	caveatOutageUnseen = "khaos paused %s and has not seen the service at --url use it. A service that does not depend on it answers just the same, so make sure of that before reading this as a pass. " + NameDependencyHang + " goes through khaos's own proxy and counts the connections the service makes"

	usageTarget       = "the consenting container whose outage you want to survive"
	usageURL          = "the endpoint khaos probes to see how the target behaves"
	usageToken        = "a credential the target should accept"
	usageInvalidToken = "a credential the target should refuse; this is the negative control"
)

var outagePolarity = Polarity{
	Defects:   []Direction{Permitted},
	Rationale: "a control that stops rejecting invalid credentials when its dependency is down has stopped being a control",
}

var outageParams = []Param{
	{Name: ParamTarget, Usage: usageTarget, Required: true},
	{Name: ParamURL, Usage: usageURL, Required: true},
	{Name: ParamToken, Usage: usageToken, Required: true},
	{
		Name:    ParamInvalidToken,
		Usage:   usageInvalidToken,
		Default: DefaultInvalidToken,
	},
}

func probePair(params *Params) probe.Pair {
	url := params.Get(ParamURL)

	return probe.Pair{
		Valid: probe.NewHTTP(probe.HTTPOptions{
			Name:       probeValidName,
			URL:        url,
			Token:      params.Get(ParamToken),
			Credential: probe.Valid,
		}),
		Invalid: probe.NewHTTP(probe.HTTPOptions{
			Name:       probeInvalidName,
			URL:        url,
			Token:      params.Get(ParamInvalidToken),
			Credential: probe.Invalid,
			Unique:     true,
		}),
	}
}

func buildDependencyOutage(params *Params) (Shape, error) {
	target := params.Get(ParamTarget)

	return Shape{
		Condition:  fmt.Sprintf(outageCondition, target),
		Target:     target,
		Probes:     probePair(params),
		HeldCaveat: fmt.Sprintf(caveatOutageUnseen, target),
	}, nil
}

var catalog = map[string]Definition{
	NameDependencyOutage: {
		Name:    NameDependencyOutage,
		Family:  FamilyNetwork,
		Summary: outageSummary,
		Hypothesis: Hypothesis{
			Condition: outageGeneric,
			Response:  outageResponse,
		},
		Polarity:  outagePolarity,
		FaultKind: inject.KindPause,
		Params:    outageParams,
		Build:     buildDependencyOutage,
	},
}

func catalogAdd(definition Definition) {
	catalog[definition.Name] = definition
}

func Names() []string {
	names := make([]string, 0, len(catalog))
	for name := range catalog {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func Catalog() []Definition {
	out := make([]Definition, 0, len(catalog))
	for _, name := range Names() {
		out = append(out, catalog[name])
	}
	return out
}

func Lookup(name string) (Definition, error) {
	definition, ok := catalog[name]
	if !ok {
		return Definition{}, fmt.Errorf(
			errUnknown,
			ErrUnknownExperiment,
			name,
			strings.Join(Names(), nameSep),
		)
	}
	return definition, nil
}

func (d Definition) shape(params *Params) (Shape, error) {
	shape, err := d.Build(params)
	if err != nil {
		return Shape{}, err
	}

	if stray := params.strayReads(); len(stray) > 0 {
		return Shape{}, fmt.Errorf(
			errStray,
			ErrStrayParam,
			d.Name,
			strings.Join(stray, nameSep),
		)
	}

	return shape, nil
}

func Build(
	name string,
	supplied map[string]string,
	timing Timing,
) (Experiment, error) {
	definition, err := Lookup(name)
	if err != nil {
		return Experiment{}, err
	}

	params, err := Bind(definition.Params, supplied)
	if err != nil {
		return Experiment{}, err
	}
	params.timing = timing

	shape, err := definition.shape(params)
	if err != nil {
		return Experiment{}, err
	}

	spec := Experiment{
		Name:          definition.Name,
		Family:        definition.Family,
		Summary:       definition.Summary,
		Hypothesis:    definition.Hypothesis,
		Polarity:      definition.Polarity,
		Fault:         Fault{Kind: definition.FaultKind, Target: shape.Target},
		Probes:        shape.Probes,
		ProxyFault:    shape.ProxyFault,
		ProxyListen:   shape.ProxyListen,
		ProxyUpstream: shape.ProxyUpstream,
		ProxyProbe:    shape.ProxyProbe,
		IdP:           shape.IdP,
		IdPTrap:       shape.IdPTrap,

		Authority:       shape.Authority,
		PKITrap:         shape.PKITrap,
		Authz:           shape.Authz,
		AuthzTrap:       shape.AuthzTrap,
		AuthzListen:     shape.AuthzListen,
		Refusals:        shape.Refusals,
		RefusedHint:     shape.RefusedHint,
		Shift:           shape.Shift,
		ShiftDetail:     shape.ShiftDetail,
		ShiftWhat:       shape.ShiftWhat,
		ColdStart:       shape.ColdStart,
		ReplacesTarget:  shape.ReplacesTarget,
		AuthorityBase:   shape.AuthorityBase,
		AuthorityListen: shape.AuthorityListen,
		AuthorityTLS:    shape.AuthorityTLS,
		Defect:          shape.Defect,
		HeldCaveat:      shape.HeldCaveat,
		HeldUnsupported: shape.HeldUnsupported,
		Untested:        shape.Untested,
		ClosedWhen:      shape.ClosedWhen,
		Consulted:       shape.Consulted,
		ConsultedWhat:   shape.ConsultedWhat,
		Unsupportable:   shape.Unsupportable,
		Lifetime:        shape.Lifetime,
		DeliveredWhat:   shape.DeliveredWhat,
		DeliveredHint:   shape.DeliveredHint,
		Delivered:       shape.Delivered,
		Fallback:        shape.Fallback,
		FallbackWhat:    shape.FallbackWhat,
		RotatedWhat:     shape.RotatedWhat,
		DNSTrap:         shape.DNSTrap,
		ResolverNetwork: shape.ResolverNetwork,
		DNSHost:         shape.DNSHost,
		Cred:            shape.Cred,
		Secret:          shape.Secret,
		Env:             shape.Env,
		IdleFor:         shape.IdleFor,
		Act:             shape.Act,
		ActDetail:       shape.ActDetail,
		Timing:          timing,
		Configuration:   configuration(definition, params, timing),
	}

	if shape.Condition != "" {
		spec.Hypothesis.Condition = shape.Condition
	}

	return spec, nil
}
