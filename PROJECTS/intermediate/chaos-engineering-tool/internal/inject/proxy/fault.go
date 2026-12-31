/*
©AngelaMos | 2026
fault.go

The faults of the proxy, and what each of them needs

Hang, Reset and EOF cut the target off, while the other three change how the
answer arrives. Nobody can arm PassThrough. It is the proxy without a fault, and
the baseline is measured through it. Latency holds back every chunk in both
directions, so the first byte of an answer is late by at least twice the delay.

Key exports:
  Kind, Fault - The name of a fault, and a fault with its delay or byte count
  Kinds, ParseKind - The faults that can be armed, and a check for a name
  ErrUnknownKind, ErrFaultIncomplete - What Validate() returns

Connects to:
  proxy.go - Arm() asks Validate(), and handle() asks Severs() what to do
  proxyfault.go - registers every kind as a fault
  network.go - turns --delay and --bytes into a Fault
*/

package proxy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type Kind string

const (
	PassThrough Kind = "pass-through"

	Hang Kind = "hang"

	Reset Kind = "reset"

	EOF Kind = "eof"

	Latency Kind = "latency"

	Partial Kind = "partial"

	SlowClose Kind = "slow-close"
)

const (
	errUnknownKind = "%w: %q (known proxy faults: %s)"
	errNeedDelay   = "%w: %s needs a positive delay"
	errNeedBytes   = "%w: %s needs a positive byte count"

	kindSep = ", "

	describePassThrough = "forward every byte between %s and its dependency, unchanged"
	describeHang        = "accept the target's connections to its dependency and never answer them"
	describeReset       = "answer the target's connections to its dependency with an immediate RST"
	describeEOF         = "accept the target's connections to its dependency and close them cleanly"
	describeLatency     = "delay every byte between %s and its dependency by %s in each direction"
	describePartial     = "forward only the first %d bytes of the dependency's answer, then close"
	describeSlowClose   = "forward the dependency's answer, then hold the connection open for %s"
)

var ErrUnknownKind = errors.New("no proxy fault is registered under that name")

var ErrFaultIncomplete = errors.New(
	"that proxy fault needs a parameter it was not given",
)

type Fault struct {
	Kind  Kind
	Delay time.Duration
	Bytes int
}

func Kinds() []string {
	kinds := []string{
		string(Hang), string(Reset), string(EOF),
		string(Latency), string(Partial), string(SlowClose),
	}
	slices.Sort(kinds)
	return kinds
}

func ParseKind(name string) (Kind, error) {
	kind := Kind(name)
	if kind == PassThrough || !slices.Contains(Kinds(), name) {
		return "", fmt.Errorf(
			errUnknownKind,
			ErrUnknownKind,
			name,
			strings.Join(Kinds(), kindSep),
		)
	}
	return kind, nil
}

func (f Fault) Validate() error {
	switch f.Kind {
	case Latency, SlowClose:
		if f.Delay <= 0 {
			return fmt.Errorf(errNeedDelay, ErrFaultIncomplete, f.Kind)
		}
	case Partial:
		if f.Bytes <= 0 {
			return fmt.Errorf(errNeedBytes, ErrFaultIncomplete, f.Kind)
		}
	case Hang, Reset, EOF:
	default:
		return fmt.Errorf(
			errUnknownKind,
			ErrUnknownKind,
			f.Kind,
			strings.Join(Kinds(), kindSep),
		)
	}

	return nil
}

func (f Fault) Describe(target string) string {
	switch f.Kind {
	case Hang:
		return describeHang
	case Reset:
		return describeReset
	case EOF:
		return describeEOF
	case Latency:
		return fmt.Sprintf(describeLatency, target, f.Delay)
	case Partial:
		return fmt.Sprintf(describePartial, f.Bytes)
	case SlowClose:
		return fmt.Sprintf(describeSlowClose, f.Delay)
	default:
		return fmt.Sprintf(describePassThrough, target)
	}
}

func (f Fault) Severs() bool {
	return f.Kind == Hang || f.Kind == Reset || f.Kind == EOF
}

func sprintf(format string, args ...any) string {
	return fmt.Sprintf(format, args...)
}
