/*
©AngelaMos | 2026
trap.go

The names of the certificate faults, and the trap, a fault with its values

A trap is plain data, because it goes into the journal as JSON. Validate refuses
what would be no fault at all, such as a window of zero, and a key that Go would
not generate.

Key exports:
  Kind, LeafExpired, RevokedViaCRL and others - The names
  Trap, Validate - One fault with its values, and whether it can be armed

Connects to:
  catalog.go - lists the faults, and has their default values and Describe()
  authority.go, defect.go - arm a trap, and build what it needs
  tls.go, tlstier.go - have the experiments
  pkifault.go - writes a trap into the journal
*/

package pki

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

type Kind string

const (
	PassThrough Kind = ""

	LeafExpired     Kind = "leaf-expired"
	LeafNotYetValid Kind = "leaf-not-yet-valid"

	IntermediateExpired Kind = "intermediate-expired"

	WrongSAN       Kind = "wrong-san"
	CommonNameOnly Kind = "common-name-only"
	NoIPSAN        Kind = "no-ip-san"

	SelfSigned          Kind = "self-signed"
	UntrustedCA         Kind = "untrusted-ca"
	MissingIntermediate Kind = "missing-intermediate"

	IssuerNotCA Kind = "issuer-not-ca"

	NameConstraintViolation Kind = "name-constraint-violation"
	PathLengthExceeded      Kind = "path-length-exceeded"

	SHA1Signature Kind = "sha1-signature"

	WeakKey                         Kind = "weak-key"
	ExcessiveLifetime               Kind = "excessive-lifetime"
	KeyUsageWithoutDigitalSignature Kind = "key-usage-no-digital-signature"

	EKUClientAuthOnly          Kind = "eku-client-auth-only"
	EKUConstrainedIntermediate Kind = "eku-constrained-intermediate"

	RevokedViaCRL Kind = "revoked-via-crl"

	StaleCRL Kind = "stale-crl"

	CRLUnreachable Kind = "crl-unreachable"

	OCSPRevoked Kind = "ocsp-revoked"
	OCSPUnknown Kind = "ocsp-unknown"

	OCSPTryLater    Kind = "ocsp-try-later"
	OCSPUnreachable Kind = "ocsp-unreachable"

	OCSPStale Kind = "ocsp-stale"

	OCSPWrongSerial Kind = "ocsp-wrong-serial"

	OCSPWrongSigner Kind = "ocsp-wrong-signer"

	NoOCSPServer Kind = "no-ocsp-server"

	StapleGarbage Kind = "staple-garbage"
	StapleAbsent  Kind = "staple-absent"

	CASwap Kind = "ca-swap"

	ClientCertExpired Kind = "client-cert-expired"
	ClientCertAbsent  Kind = "client-cert-absent"
)

const (
	describeLeafExpired     = "serve %s a certificate that expired %s ago"
	describeLeafNotYetValid = "serve %s a certificate that is not valid for another %s"
	describeIntermediateOld = "serve %s a valid leaf under an intermediate that expired %s ago"

	describeWrongSAN       = "serve %s a certificate whose SANs name a different host"
	describeCommonNameOnly = "serve %s a certificate with no SAN extension at all, naming the host only in the legacy CommonName field"
	describeNoIPSAN        = "serve %s a certificate with no IP SANs, reached by address"

	describeSelfSigned     = "serve %s a self-signed leaf where a CA-signed one is expected"
	describeUntrustedCA    = "serve %s a leaf signed by a CA it does not trust"
	describeMissingInterCA = "serve %s a valid leaf while withholding the intermediate that chains it"
	describeIssuerNotCA    = "serve %s a leaf signed by a certificate whose basic constraints say it is not a CA"
	describeNameConstraint = "serve %s a leaf for a name its issuing CA is constrained against"
	describePathLength     = "serve %s a chain one intermediate deeper than its CA's path length allows"

	describeSHA1           = "serve %s a leaf signed with SHA-1 RSA"
	describeWeakKey        = "serve %s a leaf carrying a %d-bit RSA key, which x509 path validation has no floor against"
	describeLifetime       = "serve %s a leaf valid for %d days, which nothing outside a browser enforces"
	describeKeyUsage       = "serve %s a leaf whose KeyUsage omits digitalSignature, which Verify does not check"
	describeEKUClientOnly  = "serve %s a leaf whose extended key usage permits client authentication only"
	describeEKUConstrained = "serve %s a leaf under an intermediate not authorised for server authentication"

	describeRevokedCRL     = "revoke %s's certificate in a valid, in-date CRL from its own issuer"
	describeStaleCRL       = "serve %s a correctly signed CRL that predates any revocation and whose freshness window closed %s ago"
	describeCRLUnreachable = "refuse %s's connections to the CRL distribution point while every other endpoint stays up"

	describeOCSPRevoked     = "answer %s's revocation queries with a signed Revoked response"
	describeOCSPUnknown     = "answer %s's revocation queries with a signed Unknown response"
	describeOCSPTryLater    = "answer %s's revocation queries with TryLater, the soft-fail trap"
	describeOCSPUnreachable = "refuse %s's connections to the OCSP responder while every other endpoint stays up"
	describeOCSPStale       = "answer %s with a correctly signed Good response whose freshness window closed %s ago"
	describeOCSPWrongSerial = "answer %s with a signed Good response minted for a different certificate's serial"
	describeOCSPWrongSigner = "answer %s with a Good response signed by a key its CA never delegated"
	describeNoOCSPServer    = "serve %s a leaf that names no OCSP responder at all"

	describeStapleGarbage = "staple bytes that are not an OCSP response to %s's handshake"
	describeStapleAbsent  = "omit the stapled revocation response from %s's handshake entirely"

	describeCASwap = "replace the root %s trusts with one khaos controls, and serve a chain that is valid under it"

	describeClientExpired = "require mutual TLS of %s and issue it a client identity that expired %s ago"
	describeClientAbsent  = "require mutual TLS of %s and issue it no client identity at all"
)

const (
	errNeedsDelay = "%w: %s has no magnitude, and a window of zero is indistinguishable from no fault at all"
	errNeedsHost  = "%w: %s has to name the host its certificate is served for"
	errBadBits    = "%w: %s needs an RSA size of at least %d bits, which is the smallest crypto/rsa will generate, and below %d to be a weak key at all, got %d"
	errBadDays    = "%w: %s needs a lifetime longer than %d days to exceed anything, got %d"
	errUnknown    = "%w: %q (known traps: %s)"
	trapSep       = ", "
)

var (
	ErrInvalidTrap = errors.New("that trap cannot be armed as specified")

	ErrUnknownTrap = errors.New(
		"khaos's certificate authority has no such trap",
	)
)

type Trap struct {
	Kind Kind `json:"kind"`

	Window time.Duration `json:"window,omitempty"`

	Host string `json:"host,omitempty"`

	Bits int `json:"bits,omitempty"`

	Days int `json:"days,omitempty"`
}

func (t Trap) Validate() error {
	switch t.Kind {
	case LeafExpired, LeafNotYetValid, IntermediateExpired, StaleCRL,
		OCSPStale:
		if t.Window <= 0 {
			return fmt.Errorf(errNeedsDelay, ErrInvalidTrap, t.Kind)
		}

	case WeakKey:
		if t.Bits < MinimumBits || t.Bits >= StrongBits {
			return fmt.Errorf(
				errBadBits,
				ErrInvalidTrap,
				t.Kind,
				MinimumBits,
				StrongBits,
				t.Bits,
			)
		}

	case ExcessiveLifetime:
		if t.Days <= LifetimeCapDays {
			return fmt.Errorf(
				errBadDays,
				ErrInvalidTrap,
				t.Kind,
				LifetimeCapDays,
				t.Days,
			)
		}

	default:
	}

	if t.Kind != PassThrough && t.Host == "" {
		return fmt.Errorf(errNeedsHost, ErrInvalidTrap, t.Kind)
	}

	if t.Kind != PassThrough && !slices.Contains(Kinds(), string(t.Kind)) {
		return fmt.Errorf(errUnknown, ErrUnknownTrap, t.Kind, joinKinds())
	}

	return nil
}
