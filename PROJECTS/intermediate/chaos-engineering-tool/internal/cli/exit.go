/*
©AngelaMos | 2026
exit.go

The exit codes of khaos, and --fail-on, which says which of them fail a job

Every outcome has a code of its own, so a script can tell a defect from a run
that proved nothing. --fail-on turns what it does not name into a 0, but never
code 6, a usage error or an internal error.

Key exports:
  CodeOK and eleven more - the codes, as the README lists them
  Outcome, Exit - the name of a code, and an error that carries both
  Gate - the parsed --fail-on, which ParseGate() returns

Connects to:
  experiment.go - exitFor() finds the outcome of a run
  emit.go - takes code and outcome out of an Exit for the record
  verdict.go - has the Epistemic states that epistemicExit() maps
*/

package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/khaos/internal/experiment"
)

const (
	CodeOK           = 0
	CodeUsage        = 1
	CodeDefect       = 2
	CodeDeviated     = 3
	CodeInconclusive = 4
	CodeProbe        = 5
	CodeRollback     = 6
	CodeVoid         = 7
	CodeBaseline     = 8
	CodeUnsupported  = 9
	CodeInterrupted  = 10
	CodeInternal     = 70
)

type Outcome string

const (
	OutcomeDefect       Outcome = "defect"
	OutcomeDeviated     Outcome = "deviated"
	OutcomeInconclusive Outcome = "inconclusive"
	OutcomeProbe        Outcome = "probe-error"
	OutcomeVoid         Outcome = "void"
	OutcomeBaseline     Outcome = "baseline-not-met"
	OutcomeUnsupported  Outcome = "unsupported"
	OutcomeInterrupted  Outcome = "interrupted"

	outcomeRollback Outcome = "rollback-failed"

	FailOnAny   = "any"
	FailOnNever = "never"
)

type Exit struct {
	Code    int
	Outcome Outcome
	Err     error
}

func (e *Exit) Error() string { return e.Err.Error() }
func (e *Exit) Unwrap() error { return e.Err }

func suppressible() []Outcome {
	return []Outcome{
		OutcomeDefect,
		OutcomeDeviated,
		OutcomeInconclusive,
		OutcomeProbe,
		OutcomeVoid,
		OutcomeBaseline,
		OutcomeUnsupported,
		OutcomeInterrupted,
	}
}

var ErrUnknownOutcome = errors.New(
	"that is not an outcome khaos can gate on",
)

type Gate struct {
	all     bool
	none    bool
	allowed []Outcome
}

func ParseGate(value string) (Gate, error) {
	trimmed := strings.TrimSpace(value)

	switch trimmed {
	case "", FailOnAny:
		return Gate{all: true}, nil
	case FailOnNever:
		return Gate{none: true}, nil
	}

	gate := Gate{}
	known := suppressible()

	for _, name := range strings.Split(trimmed, ",") {
		outcome := Outcome(strings.TrimSpace(name))

		if !slices.Contains(known, outcome) {
			return Gate{}, fmt.Errorf(
				errUnknownOutcome,
				ErrUnknownOutcome,
				outcome,
				joinOutcomes(known),
			)
		}

		gate.allowed = append(gate.allowed, outcome)
	}

	return gate, nil
}

func (g Gate) Apply(exit *Exit) int {
	if exit == nil {
		return CodeOK
	}

	if !slices.Contains(suppressible(), exit.Outcome) {
		return exit.Code
	}

	if g.all {
		return exit.Code
	}

	if g.none {
		return CodeOK
	}

	if slices.Contains(g.allowed, exit.Outcome) {
		return exit.Code
	}

	return CodeOK
}

func joinOutcomes(outcomes []Outcome) string {
	names := make([]string, 0, len(outcomes))
	for _, outcome := range outcomes {
		names = append(names, string(outcome))
	}

	return strings.Join(names, listSep)
}

func epistemicExit(epistemic experiment.Epistemic) (int, Outcome, bool) {
	switch epistemic {
	case experiment.ProbeError:
		return CodeProbe, OutcomeProbe, true
	case experiment.Aborted:
		return CodeVoid, OutcomeVoid, true
	case experiment.BaselineNotMet:
		return CodeBaseline, OutcomeBaseline, true
	case experiment.Unsupported:
		return CodeUnsupported, OutcomeUnsupported, true
	case experiment.Interrupted:
		return CodeInterrupted, OutcomeInterrupted, true
	default:
		return 0, "", false
	}
}

func gated(gate Gate, err error) error {
	if err == nil {
		return nil
	}

	var exit *Exit
	if !errors.As(err, &exit) {
		return err
	}

	if gate.Apply(exit) == CodeOK {
		return nil
	}

	return err
}
