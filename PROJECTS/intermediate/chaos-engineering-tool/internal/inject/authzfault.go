/*
©AngelaMos | 2026
authzfault.go

The fault in which khaos's own authorization service denies one credential

Pausing the real service would leave the target without an answer. This fault
gives it a clear 403 for one credential and a 200 for every other one. The
denied credential never gets into the journal, so Apply takes it from Env and
not from the payload. If khaos was killed, nothing is left to revert.

Key exports:
  AuthzKind, NeedsAuthz - The kind of such a fault, and whether a kind is one
  ErrNoAuthz - This run did not start the service

Connects to:
  authz.go, trap.go (authz) - the service, and what it can be armed with
  apikey.go - has the experiment, and makes the service answer 503 later on
  experiment.go (cli) - starts the service and puts it into Env
*/

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/CarterPerez-dev/khaos/internal/authz"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const (
	KindAuthzPrefix = "authz-"

	errNoAuthz = "%w: %s needs khaos's own authorization dependency, and this run did not start one"

	describeAuthz = "%s. khaos serves that dependency itself, on the address the target already asks, because no correct authorization service will answer a deny on request"
)

var ErrNoAuthz = errors.New(
	"this mutation needs khaos's authorization dependency, which is not running",
)

func AuthzKind(kind authz.Kind) string {
	return KindAuthzPrefix + string(kind)
}

type authzMutator struct {
	kind authz.Kind
}

func init() {
	for _, name := range authz.Injectable() {
		kind := authz.Kind(name)
		registry[AuthzKind(kind)] = authzMutator{kind: kind}
	}
}

func (m authzMutator) Describe(env Env, _ dockerx.Target) string {
	trap := env.AuthzTrap
	if trap.Kind != m.kind {
		trap = authz.Trap{Kind: m.kind}
	}

	return fmt.Sprintf(describeAuthz, trap.Describe())
}

func (m authzMutator) Plan(
	_ context.Context,
	env Env,
	_ dockerx.Target,
) (json.RawMessage, error) {
	if env.Authz == nil {
		return nil, fmt.Errorf(errNoAuthz, ErrNoAuthz, AuthzKind(m.kind))
	}

	if env.AuthzTrap.Kind != m.kind {
		return nil, fmt.Errorf(
			errWrongTrapKind,
			ErrTrapMismatch,
			env.AuthzTrap.Kind,
			m.kind,
		)
	}

	if err := env.AuthzTrap.Validate(); err != nil {
		return nil, err
	}

	return journal.EncodePayload(env.AuthzTrap)
}

func (m authzMutator) Apply(
	_ context.Context,
	env Env,
	_ dockerx.Target,
	_ json.RawMessage,
) error {
	if env.Authz == nil {
		return fmt.Errorf(errNoAuthz, ErrNoAuthz, AuthzKind(m.kind))
	}

	return env.Authz.Arm(env.AuthzTrap)
}

func (m authzMutator) Confirm(
	ctx context.Context,
	env Env,
	_ dockerx.Target,
) (string, bool, error) {
	if env.Authz == nil {
		return "", false, fmt.Errorf(
			errNoAuthz,
			ErrNoAuthz,
			AuthzKind(m.kind),
		)
	}

	return env.Authz.Observe(ctx)
}

func (m authzMutator) Revert(
	_ context.Context,
	env Env,
	_ journal.Record,
) error {
	if env.Authz == nil {
		return nil
	}

	env.Authz.Disarm()

	return nil
}

func NeedsAuthz(kind string) bool {
	mutator, ok := registry[kind]
	if !ok {
		return false
	}

	_, isAuthz := mutator.(authzMutator)

	return isAuthz
}

func (authzMutator) Prefix() string { return KindAuthzPrefix }
