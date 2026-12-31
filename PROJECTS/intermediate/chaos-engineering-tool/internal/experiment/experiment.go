/*
©AngelaMos | 2026
experiment.go

The types that describe an experiment and the result of a run

ProxyFault, IdPTrap, DNSTrap and similar fields are nil unless the run has to
set up what they name. Consulted and Refusals can count from any point, because
the engine takes the difference over a window. Delivered has to count from the
moment the fault is applied. Timing makes the baseline and the recovery long
enough for 5 samples, but never the fault.

Key exports:
  Experiment, Fault, Hypothesis - What to run, what breaks, what is expected
  Polarity - The directions that are a defect for this control, and why
  Timing, Result - How long each window is, and what a run returns

Connects to:
  catalog.go - Build() creates an Experiment
  engine.go - runs it, and reads the counters
  experiment.go (cli) - sets up what the fields ask for
  record.go - puts the Result into run.json
*/

package experiment

import (
	"context"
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
	hypothesisTemplate = "In the event of %s, we are confident that our system will respond with %s."

	DefaultSampleInterval = 500 * time.Millisecond
	DefaultBaselineFor    = 5 * time.Second
	DefaultFaultFor       = 20 * time.Second
	DefaultRecoveryFor    = 5 * time.Second
)

type Polarity struct {
	Defects   []Direction
	Rationale string
}

func (p Polarity) IsDefect(direction Direction) bool {
	return slices.Contains(p.Defects, direction)
}

func (p Polarity) sparing(direction Direction) Polarity {
	p.Defects = slices.DeleteFunc(
		slices.Clone(p.Defects),
		func(each Direction) bool { return each == direction },
	)

	return p
}

func (p Polarity) Declared() string {
	out := make([]string, 0, len(p.Defects))
	for _, direction := range p.Defects {
		out = append(out, string(direction))
	}
	return strings.Join(out, " or ")
}

func (p Polarity) Explain(direction Direction) string {
	switch {
	case p.IsDefect(direction):
		return sprintf(reasonDefect, direction)
	case direction == Crashed:
		return reasonDownNotDefect
	default:
		return sprintf(reasonNotDefect, direction)
	}
}

type Hypothesis struct {
	Condition string
	Response  string
}

func (h Hypothesis) String() string {
	return fmt.Sprintf(hypothesisTemplate, h.Condition, h.Response)
}

type Fault struct {
	Kind   string
	Target string
}

type Timing struct {
	SampleInterval time.Duration
	BaselineFor    time.Duration
	FaultFor       time.Duration
	RecoveryFor    time.Duration
}

func (t Timing) withDefaults() Timing {
	if t.SampleInterval <= 0 {
		t.SampleInterval = DefaultSampleInterval
	}
	if t.BaselineFor <= 0 {
		t.BaselineFor = DefaultBaselineFor
	}
	if t.FaultFor <= 0 {
		t.FaultFor = DefaultFaultFor
	}
	if t.RecoveryFor <= 0 {
		t.RecoveryFor = DefaultRecoveryFor
	}

	shortest := time.Duration(
		MinimumPaired * (1 + jitterFraction) * float64(t.SampleInterval),
	)
	t.BaselineFor = max(t.BaselineFor, shortest)
	t.RecoveryFor = max(t.RecoveryFor, shortest)

	return t
}

func (t Timing) longest(pause time.Duration) time.Duration {
	t = t.withDefaults()

	return t.BaselineFor + 2*t.FaultFor + pause + t.RecoveryFor
}

type Experiment struct {
	Name          string
	Family        string
	Summary       string
	Hypothesis    Hypothesis
	Fault         Fault
	Polarity      Polarity
	Probes        probe.Pair
	Timing        Timing
	Configuration Configuration
	AbortAfter    int

	ProxyFault *proxy.Fault

	ProxyListen   string
	ProxyUpstream string
	ProxyProbe    string

	IdP     *idp.Provider
	IdPTrap *idp.Trap

	Authority *pki.Authority
	PKITrap   *pki.Trap

	Authz       *authz.Dependency
	AuthzTrap   *authz.Trap
	AuthzListen string

	AuthorityBase   string
	AuthorityListen string
	AuthorityTLS    string

	DNSTrap         *dnsrv.Trap
	ResolverNetwork string
	DNSHost         string

	Cred *CredSpec

	Secret *inject.SecretPlan

	Env *inject.EnvPlan

	Defect string

	HeldCaveat      string
	HeldUnsupported bool
	Untested        string

	ClosedWhen []probe.Disposition

	ColdStart bool

	ReplacesTarget bool

	Consulted     func() (int64, error)
	ConsultedWhat string

	RotatedWhat string

	Refusals    func() (int64, error)
	RefusedHint string

	Shift       func(context.Context) error
	ShiftDetail string
	ShiftWhat   string

	Unsupportable string

	Lifetime *Lifetime

	DeliveredWhat string
	Delivered     func() (int64, error)
	DeliveredHint string

	Fallback     func() int64
	FallbackWhat string

	IdleFor time.Duration

	Act       func(context.Context) (string, error)
	ActDetail string
}

type Result struct {
	Experiment string `json:"experiment"`
	Family     string `json:"family"`
	RunID      string `json:"run_id"`
	Hypothesis string `json:"hypothesis"`

	Fault Fault `json:"fault"`

	StartedAt     time.Time     `json:"started_at"`
	Duration      time.Duration `json:"duration"`
	Observation   Observation   `json:"observation"`
	Verdict       Verdict       `json:"verdict"`
	Configuration Configuration `json:"configuration"`
}

func sprintf(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}
