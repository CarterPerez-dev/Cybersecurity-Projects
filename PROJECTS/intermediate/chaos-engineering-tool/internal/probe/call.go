/*
©AngelaMos | 2026
call.go

A probe that calls a function, for targets that do not speak HTTP

The function asks the question and says what the answer means, so this package
does not have to know any other protocol.

Key exports:
  CallProbe, NewCall, CallOptions - The probe, and the function that it calls

Connects to:
  probe.go - has the interface that it implements
  credtier.go - asks the databases with it
*/

package probe

import (
	"context"
	"time"
)

type CallOptions struct {
	Name       string
	Describe   string
	Credential Credential
	Call       func(context.Context) (Disposition, string)
}

type CallProbe struct {
	options CallOptions
}

func NewCall(options CallOptions) *CallProbe {
	return &CallProbe{options: options}
}

func (p *CallProbe) Name() string {
	return p.options.Name
}

func (p *CallProbe) Credential() Credential {
	return p.options.Credential
}

func (p *CallProbe) Describe() string {
	return p.options.Describe
}

func (p *CallProbe) Run(ctx context.Context) Outcome {
	started := time.Now().UTC()

	outcome := Outcome{
		At:          started,
		Credential:  p.options.Credential,
		Disposition: Unknown,
	}

	if p.options.Call == nil {
		outcome.Disposition = ProbeFailed
		outcome.Detail = detailNoCall
		return outcome
	}

	disposition, detail := p.options.Call(ctx)

	outcome.SetLatency(time.Since(started))
	outcome.Disposition = disposition
	outcome.Detail = detail

	return outcome
}

const detailNoCall = "this probe was built with nothing to call, which is khaos's own fault and not a target behaviour"
