/*
©AngelaMos | 2026
trap.go

The five faults that khaos can put on a database role

A new password, a lock and an expiry only stop new logins. Only rotate_terminate
ends open sessions. pool_rotate is for a role of the target, and for the others
khaos makes one and sets Minted, so that a revert after a crash drops it. Inert
is for the tests. Nothing really changes then, and Observe() has to notice.

Key exports:
  Trap, Kind - One fault, and which of the five it is
  Kinds, Validate - All of them, and a check of the kind and the role

Connects to:
  tier.go - carries the fault out
  credfault.go - has a Mutator for each Kind, and puts the Trap in the journal
  credential.go (experiment) - builds the experiments with them
*/

package dbx

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

type Kind string

const (
	Rotate Kind = "rotate"

	RotateTerminate Kind = "rotate_terminate"

	Lock   Kind = "lock"
	Expire Kind = "expire"

	PoolRotate Kind = "pool_rotate"
)

const (
	errUnknownTrap = "%w: %q (known credential faults: %s)"
	errNoRole      = "%w: a credential fault needs the role it acts on"

	describeRotate = "rotate %s's password at the %s it authenticates against, and leave every established session alone"

	describeRotateTerminate = "rotate %s's password at the %s it authenticates against and then terminate its sessions, which is the only control of the three that reaches a live connection"

	describeLock = "lock %s's account at the %s it authenticates against, which is what an incident runbook reaches for when a credential leaks"

	describeExpire = "put %s's credential validity in the past at the %s it authenticates against"

	describePoolRotate = "rotate the password %s's own connection pool authenticated with, without telling %s"
)

var ErrUnknownTrap = errors.New(
	"no credential fault is registered under that name",
)

var ErrNoRole = errors.New(
	"this credential fault has no role to act on",
)

type Trap struct {
	Kind   Kind   `json:"kind"`
	Role   string `json:"role"`
	Minted bool   `json:"minted"`

	Inert bool `json:"inert,omitempty"`
}

func Kinds() []string {
	return []string{
		string(Expire),
		string(Lock),
		string(PoolRotate),
		string(Rotate),
		string(RotateTerminate),
	}
}

func (t Trap) Validate() error {
	if !slices.Contains(Kinds(), string(t.Kind)) {
		return fmt.Errorf(
			errUnknownTrap,
			ErrUnknownTrap,
			t.Kind,
			strings.Join(Kinds(), ", "),
		)
	}

	if t.Role == "" {
		return fmt.Errorf(errNoRole, ErrNoRole)
	}

	return validate(t.Role)
}

func (t Trap) Describe(target string, engine Engine) string {
	switch t.Kind {
	case Rotate:
		return fmt.Sprintf(describeRotate, t.Role, engine)
	case RotateTerminate:
		return fmt.Sprintf(describeRotateTerminate, t.Role, engine)
	case Lock:
		return fmt.Sprintf(describeLock, t.Role, engine)
	case Expire:
		return fmt.Sprintf(describeExpire, t.Role, engine)
	case PoolRotate:
		return fmt.Sprintf(describePoolRotate, target, target)
	default:
		return string(t.Kind)
	}
}

func (t Trap) RotatesPassword() bool {
	switch t.Kind {
	case Rotate, RotateTerminate, PoolRotate:
		return true
	default:
		return false
	}
}
