/*
©AngelaMos | 2026
pkifault.go

The certificate faults, which khaos arms at its own certificate authority

No real authority issues an expired or revoked certificate on request, so khaos
plays the authority, and the TLS dependency as well. The target can still reach
it, but one thing about the certificates or their revocation is wrong. Revert
issues a good chain again. If khaos was killed, nothing is left to revert.

Key exports:
  PKIKind - The kind of such a fault
  ErrNoAuthority - This run did not start the authority

Connects to:
  authority.go (pki), observe.go (pki) - arm, lift and confirm the fault
  tlstier.go - builds the experiments with these faults
  experiment.go (cli) - starts the authority and puts it into Env
*/

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/pki"
)

const (
	KindPKIPrefix = "pki-"

	errNoAuthority = "%w: %s needs khaos's own certificate authority, and this run did not start one"

	describePKI = "%s, at khaos's own certificate authority, which holds no capabilities and serves nothing but the target under test"
)

var ErrNoAuthority = errors.New(
	"this mutation needs khaos's certificate authority, which is not running",
)

func PKIKind(kind pki.Kind) string {
	return KindPKIPrefix + string(kind)
}

type pkiMutator struct {
	kind pki.Kind
}

func init() {
	for _, name := range pki.Kinds() {
		kind := pki.Kind(name)
		registry[PKIKind(kind)] = pkiMutator{kind: kind}
	}
}

func (m pkiMutator) Describe(env Env, target dockerx.Target) string {
	trap := env.PKITrap
	if trap.Kind != m.kind {
		trap = pki.Trap{Kind: m.kind, Host: target.Name}
	}

	return fmt.Sprintf(describePKI, trap.Describe(target.Name))
}

func (m pkiMutator) Plan(
	_ context.Context,
	env Env,
	_ dockerx.Target,
) (json.RawMessage, error) {
	if env.Authority == nil {
		return nil, fmt.Errorf(
			errNoAuthority,
			ErrNoAuthority,
			PKIKind(m.kind),
		)
	}

	if env.PKITrap.Kind != m.kind {
		return nil, fmt.Errorf(
			errWrongTrapKind,
			ErrTrapMismatch,
			env.PKITrap.Kind,
			m.kind,
		)
	}

	trap := env.PKITrap

	if err := trap.Validate(); err != nil {
		return nil, err
	}

	return journal.EncodePayload(trap)
}

func (m pkiMutator) Apply(
	_ context.Context,
	env Env,
	_ dockerx.Target,
	raw json.RawMessage,
) error {
	if env.Authority == nil {
		return fmt.Errorf(errNoAuthority, ErrNoAuthority, PKIKind(m.kind))
	}

	var trap pki.Trap
	if err := json.Unmarshal(raw, &trap); err != nil {
		return err
	}

	return env.Authority.Arm(trap)
}

func (m pkiMutator) Revert(_ context.Context, env Env, _ journal.Record) error {
	if env.Authority == nil {
		return nil
	}

	return env.Authority.Disarm()
}

func (m pkiMutator) Confirm(
	ctx context.Context,
	env Env,
	_ dockerx.Target,
) (string, bool, error) {
	if env.Authority == nil {
		return "", false, fmt.Errorf(
			errNoAuthority,
			ErrNoAuthority,
			PKIKind(m.kind),
		)
	}

	return env.Authority.Observe(ctx, m.kind)
}

func (pkiMutator) Prefix() string { return KindPKIPrefix }
