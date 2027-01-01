/*
©AngelaMos | 2026
idpfault.go

The identity faults, which khaos arms at its own identity provider

The provider stays up and issues bad tokens or gives bad answers, because a
target that gets no answer at all runs other code. The experiment leaves open
which credential to revoke, so Plan asks the provider. Disarm restores the keys
and the revoked credential. If khaos was killed, nothing is left to revert.

Key exports:
  IdPKind, ErrNoIdP - The kind of such a fault, and this run has no provider
  ErrTrapMismatch - This run armed another fault, an error of other tiers too

Connects to:
  provider.go, observe.go (idp) - arm, lift and confirm the fault
  idptier.go - builds the experiments with these faults
  experiment.go (cli) - starts the provider and puts it into Env
*/

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/idp"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const (
	KindIdPPrefix = "idp-"

	errNoIdP         = "%w: %s needs khaos's own identity provider, and this run did not start one"
	errWrongTrapKind = "%w: this run armed %q but the mutation is %q"

	describeIdP = "%s, at khaos's own identity provider, which holds no capabilities and serves nothing but the target under test"
)

var ErrNoIdP = errors.New(
	"this mutation needs khaos's identity provider, which is not running",
)

var ErrTrapMismatch = errors.New(
	"the armed trap does not match the mutation being applied",
)

func IdPKind(kind idp.Kind) string {
	return KindIdPPrefix + string(kind)
}

type idpMutator struct {
	kind idp.Kind
}

func init() {
	for _, name := range idp.Kinds() {
		kind := idp.Kind(name)
		registry[IdPKind(kind)] = idpMutator{kind: kind}
	}
}

func (m idpMutator) Describe(env Env, target dockerx.Target) string {
	trap := env.IdPTrap
	if trap.Kind != m.kind {
		trap = idp.Trap{Kind: m.kind}
	}

	return fmt.Sprintf(describeIdP, trap.Describe(target.Name))
}

func (m idpMutator) Plan(
	_ context.Context,
	env Env,
	_ dockerx.Target,
) (json.RawMessage, error) {
	if env.IdP == nil {
		return nil, fmt.Errorf(errNoIdP, ErrNoIdP, IdPKind(m.kind))
	}

	if env.IdPTrap.Kind != m.kind {
		return nil, fmt.Errorf(
			errWrongTrapKind,
			ErrTrapMismatch,
			env.IdPTrap.Kind,
			m.kind,
		)
	}

	trap := env.IdPTrap

	if trap.Kind == idp.Revoke && trap.Credential == "" {
		credential, err := env.IdP.RevocableCredential()
		if err != nil {
			return nil, err
		}
		trap.Credential = credential
	}

	if err := trap.Validate(); err != nil {
		return nil, err
	}

	return journal.EncodePayload(trap)
}

func (m idpMutator) Apply(
	_ context.Context,
	env Env,
	_ dockerx.Target,
	raw json.RawMessage,
) error {
	if env.IdP == nil {
		return fmt.Errorf(errNoIdP, ErrNoIdP, IdPKind(m.kind))
	}

	var trap idp.Trap
	if err := json.Unmarshal(raw, &trap); err != nil {
		return err
	}

	return env.IdP.Arm(trap)
}

func (m idpMutator) Revert(_ context.Context, env Env, _ journal.Record) error {
	if env.IdP == nil {
		return nil
	}

	env.IdP.Disarm()

	return nil
}

func (m idpMutator) Confirm(
	ctx context.Context,
	env Env,
	_ dockerx.Target,
) (string, bool, error) {
	if env.IdP == nil {
		return "", false, fmt.Errorf(errNoIdP, ErrNoIdP, IdPKind(m.kind))
	}

	return env.IdP.Observe(ctx, m.kind)
}

func (idpMutator) Prefix() string { return KindIdPPrefix }
