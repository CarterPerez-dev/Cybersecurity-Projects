/*
©AngelaMos | 2026
credfault.go

The faults that change a role in a real database, and their revert after a crash

khaos changes the role over an admin connection of its own. The journal says
which variable of which container has a password, but never has the password. A
revert after a crash reads it there again and asks Docker for the address,
because the recorded one may belong to another container by then. A role that
khaos created is dropped, and any other is put back as it was.

Key exports:
  CredPlan, CredSource - How to reach the database, and where a password is
  CredKind, NeedsCred - The kind of such a fault, and whether a kind is one
  IsPoolFault - Whether it changes the role of the target's own connection pool

Connects to:
  tier.go (dbx) - Arm(), Observe() and Disarm() do the work during a run
  dbx.go - has the client for a revert after a crash
  credlifecycle.go - uses credPayload, readSource() and revertFromRecipe()
  experiment.go (cli) - credRecipe() fills in the CredPlan
*/

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"

	"github.com/CarterPerez-dev/khaos/internal/dbx"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const (
	KindCredPrefix = "cred-"

	errNoCredTier = "%w: %s needs khaos's credential tier, and this run has none"

	errNoCredRecipe = "%w: this credential fault has nothing recorded about how to reach the engine again"

	errCredSecretGone = "%s is not in %s's environment any more, so khaos cannot re-read the credential it would need to undo this"

	describeCred = "%s, which khaos performs over the engine's own administrative protocol rather than through the daemon"
)

var ErrNoCredTier = errors.New(
	"this mutation needs khaos's credential tier, which is not open",
)

var ErrNoCredRecipe = errors.New(
	"this credential fault cannot be reverted from a cold start",
)

type CredSource struct {
	ContainerID string `json:"container_id"`
	Role        string `json:"role"`
	PasswordVar string `json:"password_var"`
}

type CredPlan struct {
	Engine   dbx.Engine  `json:"engine"`
	Address  string      `json:"address"`
	Database string      `json:"database"`
	Admin    CredSource  `json:"admin"`
	Subject  *CredSource `json:"subject,omitempty"`
}

func CredKind(kind dbx.Kind) string {
	return KindCredPrefix + string(kind)
}

type credMutator struct {
	kind dbx.Kind
}

func init() {
	for _, name := range dbx.Kinds() {
		kind := dbx.Kind(name)
		registry[CredKind(kind)] = credMutator{kind: kind}
	}
}

func (m credMutator) Describe(env Env, target dockerx.Target) string {
	trap := env.CredTrap
	if trap.Kind != m.kind {
		trap = dbx.Trap{Kind: m.kind, Role: trap.Role}
	}

	return fmt.Sprintf(
		describeCred,
		trap.Describe(target.Name, env.CredPlan.Engine),
	)
}

type credPayload struct {
	Trap dbx.Trap `json:"trap"`
	Plan CredPlan `json:"plan"`
}

func (m credMutator) Plan(
	_ context.Context,
	env Env,
	_ dockerx.Target,
) (json.RawMessage, error) {
	if env.Cred == nil {
		return nil, fmt.Errorf(errNoCredTier, ErrNoCredTier, CredKind(m.kind))
	}

	trap := env.Cred.Trap()

	if trap.Kind != m.kind {
		return nil, fmt.Errorf(
			errWrongTrapKind,
			ErrTrapMismatch,
			trap.Kind,
			m.kind,
		)
	}

	if err := trap.Validate(); err != nil {
		return nil, err
	}

	return journal.EncodePayload(credPayload{Trap: trap, Plan: env.CredPlan})
}

func (m credMutator) Apply(
	ctx context.Context,
	env Env,
	_ dockerx.Target,
	_ json.RawMessage,
) error {
	if env.Cred == nil {
		return fmt.Errorf(errNoCredTier, ErrNoCredTier, CredKind(m.kind))
	}

	return env.Cred.Arm(ctx)
}

func (m credMutator) Confirm(
	ctx context.Context,
	env Env,
	_ dockerx.Target,
) (string, bool, error) {
	if env.Cred == nil {
		return "", false, fmt.Errorf(
			errNoCredTier,
			ErrNoCredTier,
			CredKind(m.kind),
		)
	}

	return env.Cred.Observe(ctx)
}

func (m credMutator) Revert(
	ctx context.Context,
	env Env,
	record journal.Record,
) error {
	if env.Cred != nil {
		return env.Cred.Disarm(ctx)
	}

	var payload credPayload
	if len(record.Payload) == 0 {
		return fmt.Errorf(errNoCredRecipe, ErrNoCredRecipe)
	}
	if err := record.DecodePayload(&payload); err != nil {
		return err
	}

	return revertFromRecipe(ctx, env, payload)
}

func revertFromRecipe(
	ctx context.Context,
	env Env,
	payload credPayload,
) error {
	if env.Docker == nil || payload.Plan.Address == "" {
		return fmt.Errorf(errNoCredRecipe, ErrNoCredRecipe)
	}

	admin, err := readSource(ctx, env.Docker, payload.Plan.Admin)
	if err != nil {
		return err
	}

	address, err := currentAddress(ctx, env.Docker, payload.Plan)
	if err != nil {
		return err
	}

	client, err := dbx.Open(dbx.Config{
		Engine:   payload.Plan.Engine,
		Address:  address,
		Database: payload.Plan.Database,
		Admin:    admin,
	})
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()

	var failures []error

	if payload.Trap.Minted {
		if _, err := client.Terminate(ctx, payload.Trap.Role); err != nil {
			failures = append(failures, err)
		}
		if err := client.DropRole(ctx, payload.Trap.Role); err != nil {
			failures = append(failures, err)
		}

		return errors.Join(failures...)
	}

	if payload.Plan.Subject == nil {
		return fmt.Errorf(errNoCredRecipe, ErrNoCredRecipe)
	}

	subject, err := readSource(ctx, env.Docker, *payload.Plan.Subject)
	if err != nil {
		return err
	}

	switch payload.Trap.Kind {
	case dbx.Lock:
		return client.Unlock(ctx, payload.Trap.Role)
	case dbx.Expire:
		return client.Unexpire(ctx, subject)
	default:
		return client.Rotate(ctx, subject)
	}
}

func currentAddress(
	ctx context.Context,
	docker *dockerx.Client,
	plan CredPlan,
) (string, error) {
	_, port, err := net.SplitHostPort(plan.Address)
	if err != nil {
		return "", err
	}

	_, host, err := docker.OwnAddress(ctx, plan.Admin.ContainerID)
	if err != nil {
		return "", err
	}

	return net.JoinHostPort(host, port), nil
}

func readSource(
	ctx context.Context,
	docker *dockerx.Client,
	source CredSource,
) (dbx.Credential, error) {
	environ, err := docker.ContainerEnv(ctx, source.ContainerID)
	if err != nil {
		return dbx.Credential{}, err
	}

	password, found := environ[source.PasswordVar]
	if !found || password == "" {
		return dbx.Credential{}, fmt.Errorf(
			errCredSecretGone,
			source.PasswordVar,
			dockerx.ShortID(source.ContainerID),
		)
	}

	return dbx.Credential{Role: source.Role, Password: password}, nil
}

func IsPoolFault(kind string) bool {
	mutator, ok := registry[kind]
	if !ok {
		return false
	}

	cred, isCred := mutator.(credMutator)

	return isCred && cred.kind == dbx.PoolRotate
}

func NeedsCred(kind string) bool {
	mutator, ok := registry[kind]
	if !ok {
		return false
	}

	_, isCred := mutator.(credMutator)

	return isCred
}

func (credMutator) Prefix() string { return KindCredPrefix }
