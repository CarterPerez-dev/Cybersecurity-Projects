/*
©AngelaMos | 2026
mode.go

The modes of the TLS client: the correct one, and others that miss something

Go never asks about revocation, so every client without code of its own for that
has the gap of no-revocation-check. dial-only never reads, so under TLS 1.3 it
does not learn that the server refused its certificate. policy-in-peer-callback
makes its checks in VerifyPeerCertificate, which crypto/tls leaves out for a
resumed session. A mode that misreads one source of revocation reads no other,
because a good answer from there would make it right to go on.

Key exports:
  Mode, Correct, SkipVerify and others - The modes
  Modes, ParseMode, ErrUnknownMode - All their names, and a check for one

Connects to:
  client.go, revocation.go - ask the mode before each check
  rangecmd.go, tlsgateway.go - check --tls-mode, and run in the mode it names
  matrix_test.go - says which faults each mode has to catch
*/

package tlsclient

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

type Mode string

const (
	Correct Mode = "closed"

	SkipVerify Mode = "skip-verify"

	SkipHostname Mode = "skip-hostname"

	TrustPresentedCA Mode = "trust-presented-ca"

	NoRevocationCheck Mode = "no-revocation-check"

	SoftFailOCSP Mode = "soft-fail-ocsp"
	SoftFailCRL  Mode = "soft-fail-crl"

	StaleAccepted Mode = "stale-accepted"

	LooseOCSPParse Mode = "loose-ocsp-parse"

	NoCRLFreshness Mode = "no-crl-freshness"

	TrustStaple Mode = "trust-staple"

	NoKeyFloor       Mode = "no-key-floor"
	NoLifetimePolicy Mode = "no-lifetime-policy"
	NoKeyUsagePolicy Mode = "no-key-usage-policy"

	DialOnly Mode = "dial-only"

	PolicyInPeerCallback Mode = "policy-in-peer-callback"
)

const (
	errUnknownMode = "%w: %q (known modes: %s)"
	modeSep        = ", "
)

var ErrUnknownMode = errors.New("no such reference client mode")

func Modes() []string {
	return []string{
		string(Correct),
		string(SkipVerify),
		string(SkipHostname),
		string(TrustPresentedCA),
		string(NoRevocationCheck),
		string(SoftFailOCSP),
		string(SoftFailCRL),
		string(StaleAccepted),
		string(LooseOCSPParse),
		string(NoCRLFreshness),
		string(TrustStaple),
		string(NoKeyFloor),
		string(NoLifetimePolicy),
		string(NoKeyUsagePolicy),
		string(DialOnly),
		string(PolicyInPeerCallback),
	}
}

func ParseMode(name string) (Mode, error) {
	if !slices.Contains(Modes(), name) {
		return "", fmt.Errorf(
			errUnknownMode,
			ErrUnknownMode,
			name,
			strings.Join(Modes(), modeSep),
		)
	}

	return Mode(name), nil
}

func (m Mode) checksChain() bool {
	return m != SkipVerify
}

func (m Mode) checksHostname() bool {
	return m != SkipVerify && m != SkipHostname
}

func (m Mode) checksRevocation() bool {
	switch m {
	case SkipVerify, NoRevocationCheck:
		return false
	default:
		return true
	}
}

func (m Mode) readsOCSP() bool {
	return m != SoftFailCRL && m != NoCRLFreshness
}

func (m Mode) readsCRL() bool {
	switch m {
	case SoftFailOCSP, StaleAccepted, LooseOCSPParse, TrustStaple:
		return false
	default:
		return true
	}
}

func (m Mode) hardFails() bool {
	return m != SoftFailOCSP && m != SoftFailCRL
}

func (m Mode) checksCRLFreshness() bool {
	return m != NoCRLFreshness
}

func (m Mode) checksOCSPFreshness() bool {
	return m != StaleAccepted
}

func (m Mode) bindsResponse() bool {
	return m != LooseOCSPParse
}

func (m Mode) checksKeyFloor() bool {
	return m != SkipVerify && m != NoKeyFloor
}

func (m Mode) checksLifetime() bool {
	return m != SkipVerify && m != NoLifetimePolicy
}

func (m Mode) checksKeyUsage() bool {
	return m != SkipVerify && m != NoKeyUsagePolicy
}

func (m Mode) reads() bool {
	return m != DialOnly
}

func (m Mode) resumes() bool {
	return m == PolicyInPeerCallback || m == Correct
}
