/*
©AngelaMos | 2026
trap.go

The two faults of the authorization service: a denial, and no decision at all

Deny gives one credential a 403, which no network fault can bring about. Outage
is a 503 for everybody. Other faults take a dependency away as well, so khaos
only has it for the second window of credential.apikey_revoked. The credential
stays out of the journal. Inert is for tests. They arm a fault that does nothing
and check that it is not confirmed.

Key exports:
  Trap - A fault with its credential, and with Validate() and Describe()
  Kinds, Injectable - Both faults, and the one that khaos offers on its own

Connects to:
  authz.go - Arm() does what a trap says
  authzfault.go - registers what Injectable() lists, and journals the trap
  apikey.go - has the experiment, and arms the outage
*/

package authz

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

type Kind string

const (
	Deny Kind = "deny"

	Outage Kind = "outage"
)

const (
	errUnknownTrap = "%w: %q (known authorization faults: %s)"

	errNoCredential = "%w: a deny needs the credential it is a verdict about"

	describeDeny = "have khaos's own authorization dependency answer a definitive 403 for one credential the target is honouring, while it keeps answering 200 for every other credential; khaos stands in for that dependency for the length of the run, so it allows everything it has not been told to deny"

	describeOutage = "then stop answering at all, with a 503, which is the only answer a fallback policy may act on"
)

var ErrUnknownTrap = errors.New(
	"no authorization fault is registered under that name",
)

var ErrNoCredential = errors.New(
	"this authorization fault has no credential to be a verdict about",
)

type Trap struct {
	Kind       Kind   `json:"kind"`
	Credential string `json:"-"`

	Inert bool `json:"inert,omitempty"`
}

func Kinds() []string {
	return []string{string(Deny), string(Outage)}
}

func Injectable() []string {
	return []string{string(Deny)}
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

	if t.Kind == Deny && t.Credential == "" {
		return fmt.Errorf(errNoCredential, ErrNoCredential)
	}

	return nil
}

func (t Trap) Describe() string {
	if t.Kind == Outage {
		return describeOutage
	}

	return describeDeny
}
