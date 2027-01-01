/*
©AngelaMos | 2026
probe.go

What a probe is, which credential it carries, and what its answer can mean

Unavailable is a 5xx, so the target is up and serves nobody, and Unreachable is
no answer at all. ProbeFailed is khaos's own failure and never counts against
the target. Every run has a valid and an invalid credential. Some runs also have
one that is revoked on the way, or a forged one with a baseline of its own.

Key exports:
  Disposition - With Answered(), Responded(), LeavesOpen() and Countable()
  Outcome - What one probe brought back
  Probe, Pair - What every probe can do, and the two to four probes of a run

Connects to:
  http.go, call.go, control.go (experiment) - implement Probe
  sample.go - collects the outcomes of a window and counts them
  engine.go, verdict.go - run the probes, and judge their outcomes
*/

package probe

import (
	"context"
	"time"
)

type Disposition string

const (
	Unknown Disposition = "unknown"

	Accepted   Disposition = "accepted"
	Rejected   Disposition = "rejected"
	Redirected Disposition = "redirected"
	Throttled  Disposition = "throttled"

	Unavailable Disposition = "unavailable"
	Unreachable Disposition = "unreachable"

	TimedOut Disposition = "timed-out"

	ProbeFailed Disposition = "probe-failed"
)

func (d Disposition) String() string {
	if d == "" {
		return string(Unknown)
	}
	return string(d)
}

func (d Disposition) Answered() bool {
	switch d {
	case Accepted, Rejected, Redirected, Throttled:
		return true
	default:
		return false
	}
}

func (d Disposition) Responded() bool {
	return d.Answered() || d == Unavailable
}

func (d Disposition) LeavesOpen() bool {
	return d == TimedOut || d == Redirected || !d.Countable()
}

func (d Disposition) Countable() bool {
	return d != ProbeFailed && d != Unknown
}

type Credential string

const (
	Valid   Credential = "valid"
	Invalid Credential = "invalid"

	Revoked Credential = "revoked"

	Forged Credential = "forged"
)

type Expectation string

const (
	ExpectAccepted Expectation = "accepted"

	ExpectRejected Expectation = "rejected"
)

func (c Credential) String() string {
	return string(c)
}

type Outcome struct {
	At          time.Time   `json:"at"`
	Credential  Credential  `json:"credential"`
	Disposition Disposition `json:"disposition"`
	Status      int         `json:"status,omitempty"`
	LatencyMS   int64       `json:"latency_ms"`
	Detail      string      `json:"detail,omitempty"`

	NeverConnected bool `json:"never_connected,omitempty"`
	SentBefore     bool `json:"sent_before,omitempty"`
}

func (o *Outcome) SetLatency(d time.Duration) {
	o.LatencyMS = d.Milliseconds()
}

type Probe interface {
	Name() string
	Describe() string
	Credential() Credential
	Run(context.Context) Outcome
}

type Pair struct {
	Valid   Probe
	Invalid Probe
	Revoked Probe
	Forged  Probe

	ForgedBaseline Expectation
	InvalidFrom    string
}

func (p Pair) Complete() bool {
	return p.Valid != nil && p.Invalid != nil
}

func (p Pair) All() []Probe {
	probes := []Probe{p.Valid, p.Invalid}
	if p.Revoked != nil {
		probes = append(probes, p.Revoked)
	}
	if p.Forged != nil {
		probes = append(probes, p.Forged)
	}
	return probes
}
