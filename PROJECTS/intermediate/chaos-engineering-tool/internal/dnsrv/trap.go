/*
©AngelaMos | 2026
trap.go

The DNS faults, with their limits and a sentence that describes each of them

Docker's own resolver sits between the target and khaos. It turns REFUSED into
SERVFAIL and gives up after 4 seconds, so khaos never arms Refused or Timeout,
and keeps every delay below that. HonestTTL is the lifetime of Docker's own
answers. DefaultWrongAddress is reserved for documentation (RFC 5737), so
nothing answers there. A resolver can be older than khaos, so the JSON names of
a Trap have to stay.

Key exports:
  Trap, Kind, Kinds - A fault with its values, and all faults there are
  Describe, Validate - What a trap does to a target, and whether it can be armed
  Masked, MaskedReason, ValidateShape - For the two faults that Docker hides

Connects to:
  resolver.go, observe.go - serve the faults, and confirm them
  dns.go, dnstier.go - have the experiments with them
  dnsfault.go - writes a trap into the journal, and arms it
*/

package dnsrv

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

type Kind string

const (
	PassThrough Kind = ""

	NXDomain Kind = "nxdomain"

	ServFail Kind = "servfail"

	SlowResponse Kind = "slow-response"

	WrongAddress Kind = "wrong-address"

	CNAMEChain Kind = "cname-chain"

	CNAMELoop Kind = "cname-loop"

	Truncation Kind = "truncation"

	TruncationNoTCP Kind = "truncation-no-tcp"

	TTLZero Kind = "ttl-zero"
	TTLLong Kind = "ttl-long"

	AddressRotated Kind = "address-rotated"

	Refused Kind = "refused"
	Timeout Kind = "timeout"
)

const (
	MaxDelay = 3999 * time.Millisecond

	DefaultDelay = 3 * time.Second

	LongTTL = 604800

	HonestTTL = 600

	ShortTTL = 2

	DefaultWrongAddress = "198.51.100.66"
)

const (
	describeNXDomain = "answer %s that the dependency's name does not exist"
	describeServFail = "answer %s that resolving the dependency's name failed temporarily"
	describeSlow     = "hold %s's lookup of the dependency for %s before answering correctly"
	describeWrong    = "answer %s that the dependency is at %s, an address nobody approved"
	describeChain    = "answer %s with a %d-hop CNAME ending outside the name it asked for"
	describeLoop     = "answer %s with a CNAME cycle"
	describeTrunc    = "answer %s over UDP with the truncation bit set, and completely over TCP"
	describeTruncNo  = "answer %s with the truncation bit set over UDP and refuse to complete over TCP either"
	describeTTLZero  = "answer %s correctly with a TTL of zero, so nothing may cache it"
	describeTTLLong  = "answer %s correctly with a TTL of %d seconds, so a cache pins it for a week; khaos cannot take that answer back, and restarting the target is what clears it"

	describeRotated = "MOVE %s's dependency to %s in the zone itself, the way an operator performs a DNS failover or an endpoint revocation, and measure whether the change reaches it at all"

	describeRefused = "answer %s REFUSED, which khaos cannot deliver"
	describeTimeout = "drop %s's query entirely, which khaos cannot deliver"

	describeUnknown = "an unrecognised DNS fault"
)

const (
	errUnknownKind = "%w: %q (known faults: %s)"
	errMasked      = "%w: %s"
	errDelayRange  = "%w: %s was asked for a %s delay, and the ceiling is %s"
	errNoHost      = "%w: %s needs the dependency's name, and none was given"
	errBadAddress  = "%w: %q is not an IP address"
	errNoRotation  = "%w: %s needs the address to move the name TO; a rotation with no destination is not a rotation"
	errNotV4       = "%w: %q is an IPv6 address, and khaos serves and confirms IPv4 only, so a target that asks for one would get no address at all"

	maskedRefused = "Docker's embedded resolver rewrites REFUSED to SERVFAIL before the target sees it. `forwardExtDNS` treats REFUSED as a reason to try the next upstream, and with one upstream configured there is no next one, so the client is answered SERVFAIL. khaos will not deliver SERVFAIL and call it REFUSED, because a real library branches on the rcode and the branch is the finding. Run `dns.servfail` to measure the branch the target will actually take"

	maskedTimeout = "Docker's embedded resolver answers SERVFAIL at a measured 4.001s rather than letting a query go unanswered, so a true socket timeout cannot reach a container on a user-defined bridge. Its `extIOTimeout` is 4 seconds and the ceiling is not configurable. khaos will not deliver an rcode and call it a timeout. Run `dns.slow_response` with a delay under 4s for a late answer, or `dns.servfail` for the definite failure the target would really get"

	chainHops = 3
)

var ErrUnknownKind = errors.New("no DNS fault is registered under that name")

var ErrMasked = errors.New(
	"khaos refuses this DNS fault because Docker's embedded resolver would rewrite it",
)

var ErrDelayRange = errors.New(
	"that delay is at or above the embedded resolver's ceiling, where this fault becomes a different one",
)

var ErrNoHost = errors.New("this DNS fault needs a name to act on")

var ErrNoRotation = errors.New(
	"a rotation needs the address it moves the name to",
)

var ErrBadAddress = errors.New("that is not an address khaos can serve")

type Trap struct {
	Kind Kind   `json:"kind"`
	Host string `json:"host"`

	Delay time.Duration `json:"delay,omitempty"`

	Address string `json:"address,omitempty"`

	HonestTTL uint32 `json:"honest_ttl,omitempty"`

	Inert bool `json:"inert,omitempty"`
}

func Kinds() []string {
	return []string{
		string(NXDomain),
		string(ServFail),
		string(SlowResponse),
		string(WrongAddress),
		string(CNAMEChain),
		string(CNAMELoop),
		string(Truncation),
		string(TruncationNoTCP),
		string(TTLZero),
		string(TTLLong),
		string(AddressRotated),
		string(Refused),
		string(Timeout),
	}
}

func Deliverable(kind Kind) bool {
	return !slices.Contains(masked, kind)
}

var masked = []Kind{Refused, Timeout}

func MaskedReason(kind Kind) string {
	switch kind {
	case Refused:
		return maskedRefused
	case Timeout:
		return maskedTimeout
	default:
		return ""
	}
}

func Masked(kind Kind) error {
	if Deliverable(kind) {
		return nil
	}

	return fmt.Errorf(errMasked, ErrMasked, MaskedReason(kind))
}

func Known(kind Kind) bool {
	return kind == PassThrough || slices.Contains(Kinds(), string(kind))
}

func (t Trap) Describe(target string) string {
	switch t.Kind {
	case NXDomain:
		return fmt.Sprintf(describeNXDomain, target)
	case ServFail:
		return fmt.Sprintf(describeServFail, target)
	case SlowResponse:
		return fmt.Sprintf(describeSlow, target, t.delay())
	case WrongAddress:
		return fmt.Sprintf(describeWrong, target, t.address())
	case CNAMEChain:
		return fmt.Sprintf(describeChain, target, chainHops)
	case CNAMELoop:
		return fmt.Sprintf(describeLoop, target)
	case Truncation:
		return fmt.Sprintf(describeTrunc, target)
	case TruncationNoTCP:
		return fmt.Sprintf(describeTruncNo, target)
	case TTLZero:
		return fmt.Sprintf(describeTTLZero, target)
	case TTLLong:
		return fmt.Sprintf(describeTTLLong, target, LongTTL)
	case AddressRotated:
		return fmt.Sprintf(describeRotated, target, t.address())
	case Refused:
		return fmt.Sprintf(describeRefused, target)
	case Timeout:
		return fmt.Sprintf(describeTimeout, target)
	case PassThrough:
		return describeUnknown
	default:
		return describeUnknown
	}
}

func (t Trap) Validate() error {
	if err := t.ValidateShape(); err != nil {
		return err
	}

	return Masked(t.Kind)
}

func (t Trap) ValidateShape() error {
	if !Known(t.Kind) {
		return fmt.Errorf(
			errUnknownKind,
			ErrUnknownKind,
			string(t.Kind),
			joinKinds(),
		)
	}

	if t.Kind == PassThrough {
		return nil
	}

	if t.Host == "" {
		return fmt.Errorf(errNoHost, ErrNoHost, string(t.Kind))
	}

	if t.Kind == SlowResponse && t.Delay > MaxDelay {
		return fmt.Errorf(
			errDelayRange,
			ErrDelayRange,
			string(t.Kind),
			t.Delay,
			MaxDelay,
		)
	}

	if t.Kind == AddressRotated && t.Address == "" {
		return fmt.Errorf(errNoRotation, ErrNoRotation, string(t.Kind))
	}

	return validAddress(t.address())
}

func (t Trap) delay() time.Duration {
	if t.Delay <= 0 {
		return DefaultDelay
	}
	return t.Delay
}

func (t Trap) address() string {
	if t.Address == "" {
		return DefaultWrongAddress
	}
	return t.Address
}

func (t Trap) ttl() uint32 {
	switch t.Kind {
	case TTLZero:
		return 0
	case TTLLong:
		return LongTTL
	default:
		if t.HonestTTL > 0 {
			return t.HonestTTL
		}

		return HonestTTL
	}
}

func (t Trap) Lifetime() time.Duration {
	return time.Duration(t.ttl()) * time.Second
}

func (t Trap) Before() Trap {
	return Trap{Host: t.Host, HonestTTL: t.HonestTTL}
}

func joinKinds() string {
	return joinWith(Kinds(), ", ")
}

func sorted(values []string) []string {
	out := slices.Clone(values)
	slices.Sort(out)
	return out
}
