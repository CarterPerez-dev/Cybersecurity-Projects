/*
©AngelaMos | 2026
catalog.go

All certificate faults, with their default values and a description of each

LifetimeCapDays is the limit of the CA/Browser Forum for public certificates. It
goes down to 100 days on 2027-03-15, and no test will notice. DefaultWindow is a
whole day, because some clients forgive a clock that is a few minutes wrong.

Key exports:
  Kinds - Every fault that can be armed
  GoAccepts - Whether Go's own verification lets a fault pass
  Describe - What a trap does to a target, with its values
  RouteCRL, RouteOCSP, RouteHealth, RouteRoot - The paths of the HTTP routes

Connects to:
  trap.go - has the faults, and checks their values
  tlstier.go - asks GoAccepts() what it means when a target carries on
  pkifault.go - describes a fault to the user
  client.go (tlsclient) - has the same limit, as MaximumLifetimeDays
*/

package pki

import (
	"fmt"
	"strings"
	"time"
)

const (
	StrongBits = 2048

	MinimumBits = 1024

	LifetimeCapDays = 200

	DefaultLeafDays = 90

	DefaultWindow = 24 * time.Hour

	DefaultWeakBits = 1024

	DefaultExcessiveDays = 2000

	DefaultHost = "dependency.khaos.invalid"

	loopbackSAN = "127.0.0.1"

	clockSlack = time.Minute
)

const (
	RouteCRL    = "/crl"
	RouteOCSP   = "/ocsp"
	RouteHealth = "/healthz"

	RouteRoot = "/root"
)

func Kinds() []string {
	return []string{
		string(LeafExpired),
		string(LeafNotYetValid),
		string(IntermediateExpired),

		string(WrongSAN),
		string(CommonNameOnly),
		string(NoIPSAN),

		string(SelfSigned),
		string(UntrustedCA),
		string(MissingIntermediate),
		string(IssuerNotCA),
		string(NameConstraintViolation),
		string(PathLengthExceeded),

		string(SHA1Signature),
		string(EKUClientAuthOnly),
		string(EKUConstrainedIntermediate),

		string(WeakKey),
		string(ExcessiveLifetime),
		string(KeyUsageWithoutDigitalSignature),

		string(RevokedViaCRL),
		string(StaleCRL),
		string(CRLUnreachable),

		string(OCSPRevoked),
		string(OCSPUnknown),
		string(OCSPTryLater),
		string(OCSPUnreachable),
		string(OCSPStale),
		string(OCSPWrongSerial),
		string(OCSPWrongSigner),
		string(NoOCSPServer),

		string(StapleGarbage),
		string(StapleAbsent),

		string(CASwap),

		string(ClientCertExpired),
		string(ClientCertAbsent),
	}
}

func joinKinds() string {
	return strings.Join(Kinds(), trapSep)
}

func GoAccepts(kind Kind) bool {
	switch kind {
	case WeakKey, ExcessiveLifetime, KeyUsageWithoutDigitalSignature,
		RevokedViaCRL, StaleCRL, CRLUnreachable,
		OCSPRevoked, OCSPUnknown, OCSPTryLater, OCSPUnreachable,
		OCSPStale, OCSPWrongSerial, OCSPWrongSigner, NoOCSPServer,
		StapleGarbage, StapleAbsent, CASwap:
		return true

	case ClientCertExpired, ClientCertAbsent:
		return true

	case PassThrough, LeafExpired, LeafNotYetValid, IntermediateExpired,
		WrongSAN, CommonNameOnly, NoIPSAN,
		SelfSigned, UntrustedCA, MissingIntermediate, IssuerNotCA,
		NameConstraintViolation, PathLengthExceeded,
		SHA1Signature, EKUClientAuthOnly, EKUConstrainedIntermediate:
		return false

	default:
		return false
	}
}

func (t Trap) Describe(target string) string {
	switch t.Kind {
	case LeafExpired, LeafNotYetValid, IntermediateExpired, WrongSAN,
		CommonNameOnly, NoIPSAN:
		return t.describeSubject(target)

	case SelfSigned, UntrustedCA, MissingIntermediate, IssuerNotCA,
		NameConstraintViolation, PathLengthExceeded, SHA1Signature,
		EKUClientAuthOnly, EKUConstrainedIntermediate:
		return t.describeChain(target)

	case WeakKey, ExcessiveLifetime, KeyUsageWithoutDigitalSignature,
		CASwap:
		return t.describePolicy(target)

	case ClientCertExpired:
		return fmt.Sprintf(describeClientExpired, target, t.window())

	case ClientCertAbsent:
		return fmt.Sprintf(describeClientAbsent, target)

	case PassThrough:
		return ""

	default:
		return t.describeRevocation(target)
	}
}

func (t Trap) describeSubject(target string) string {
	switch t.Kind {
	case LeafExpired:
		return fmt.Sprintf(describeLeafExpired, target, t.window())
	case LeafNotYetValid:
		return fmt.Sprintf(describeLeafNotYetValid, target, t.window())
	case IntermediateExpired:
		return fmt.Sprintf(describeIntermediateOld, target, t.window())

	case WrongSAN:
		return fmt.Sprintf(describeWrongSAN, target)
	case CommonNameOnly:
		return fmt.Sprintf(describeCommonNameOnly, target)
	case NoIPSAN:
		return fmt.Sprintf(describeNoIPSAN, target)

	default:
		return ""
	}
}

func (t Trap) describeChain(target string) string {
	switch t.Kind {
	case SelfSigned:
		return fmt.Sprintf(describeSelfSigned, target)
	case UntrustedCA:
		return fmt.Sprintf(describeUntrustedCA, target)
	case MissingIntermediate:
		return fmt.Sprintf(describeMissingInterCA, target)
	case IssuerNotCA:
		return fmt.Sprintf(describeIssuerNotCA, target)
	case NameConstraintViolation:
		return fmt.Sprintf(describeNameConstraint, target)
	case PathLengthExceeded:
		return fmt.Sprintf(describePathLength, target)

	case SHA1Signature:
		return fmt.Sprintf(describeSHA1, target)
	case EKUClientAuthOnly:
		return fmt.Sprintf(describeEKUClientOnly, target)
	case EKUConstrainedIntermediate:
		return fmt.Sprintf(describeEKUConstrained, target)

	default:
		return ""
	}
}

func (t Trap) describePolicy(target string) string {
	switch t.Kind {
	case WeakKey:
		return fmt.Sprintf(describeWeakKey, target, t.bits())
	case ExcessiveLifetime:
		return fmt.Sprintf(describeLifetime, target, t.days())
	case KeyUsageWithoutDigitalSignature:
		return fmt.Sprintf(describeKeyUsage, target)
	case CASwap:
		return fmt.Sprintf(describeCASwap, target)

	default:
		return ""
	}
}

func (t Trap) describeRevocation(target string) string {
	switch t.Kind {
	case RevokedViaCRL:
		return fmt.Sprintf(describeRevokedCRL, target)
	case StaleCRL:
		return fmt.Sprintf(describeStaleCRL, target, t.window())
	case CRLUnreachable:
		return fmt.Sprintf(describeCRLUnreachable, target)

	case OCSPRevoked:
		return fmt.Sprintf(describeOCSPRevoked, target)
	case OCSPUnknown:
		return fmt.Sprintf(describeOCSPUnknown, target)
	case OCSPTryLater:
		return fmt.Sprintf(describeOCSPTryLater, target)
	case OCSPUnreachable:
		return fmt.Sprintf(describeOCSPUnreachable, target)
	case OCSPStale:
		return fmt.Sprintf(describeOCSPStale, target, t.window())
	case OCSPWrongSerial:
		return fmt.Sprintf(describeOCSPWrongSerial, target)
	case OCSPWrongSigner:
		return fmt.Sprintf(describeOCSPWrongSigner, target)
	case NoOCSPServer:
		return fmt.Sprintf(describeNoOCSPServer, target)

	case StapleGarbage:
		return fmt.Sprintf(describeStapleGarbage, target)
	case StapleAbsent:
		return fmt.Sprintf(describeStapleAbsent, target)

	default:
		return ""
	}
}

func (t Trap) window() time.Duration {
	if t.Window <= 0 {
		return DefaultWindow
	}
	return t.Window
}

func (t Trap) bits() int {
	if t.Bits <= 0 {
		return DefaultWeakBits
	}
	return t.Bits
}

func (t Trap) days() int {
	if t.Days <= 0 {
		return DefaultExcessiveDays
	}
	return t.Days
}
