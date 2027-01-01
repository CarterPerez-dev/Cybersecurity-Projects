/*
©AngelaMos | 2026
secretfault.go

The faults that break the secret file of a service

A short-lived container of khaos does the work inside the mount. Docker's own
copy call would put a new file there, and a service that keeps the old one open
would never notice. A secret is also often mounted read-only in the target,
while a helper can mount the same volume for writing. Plan notes size and mode
in env.SecretPlan, because Confirm looks for a change in the target itself.

Key exports:
  SecretPlan - The file, its mount, and what it was like before the fault
  SecretKind, NeedsSecret - The kind of such a fault, and whether a kind is one
  ErrSecretUnreachable - The secret itself is the mount, so a copy has no room

Connects to:
  secretfile.go - breaks and restores the file inside the helper
  secretcmd.go - has to know each flag that mutateArgs() passes to the helper
  mutator.go - starts a helper, and removes those that a crash left behind
  refuse_fault.go - finds who else reads the secret, and who ignores its mode
*/

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/secretfile"
)

const (
	KindSecretPrefix = "secret-"

	errNoSecretPlan = "%w: %s needs to be told which secret file to break"

	errSecretIsMountPoint = "%w: %s IS the mount point rather than a file inside one, so the target's mount has no room for the copy khaos would restore it from. Compose delivers a `secrets:` entry with a `file:` this way; mount the directory that holds the secret, or a volume, instead"

	describeSecret = "%s, performed in place by a short-lived container of khaos's own that mounts only %s, drops all capabilities except DAC_OVERRIDE for reading and writing the secret and FOWNER for restoring its permissions, and joins no network"

	confirmEmpty      = "the target's own copy of %s is now zero bytes, and os.ReadFile returns no error on one"
	confirmTruncated  = "the target's own copy of %s is %d bytes where it was %d"
	confirmMissing    = "%s is gone from the target's own filesystem"
	confirmUnreadable = "the target's own copy of %s is mode %04o, which is the one shape of the four that errors on the read itself"

	applyMode   = "--mode"
	applyPath   = "--path"
	applyAside  = "--aside"
	applyBytes  = "--bytes"
	applyBack   = "--restore"
	mutateVerb  = "secret-mutate"
	bytesFormat = "%d"

	readableBits = 0o444
	modeBits     = 0o777

	errNoSecretThere = "%w: %s is not in %s's filesystem, so there is no secret for khaos to break"
)

var ErrNoSecretPlan = errors.New(
	"this mutation has no secret file to act on",
)

var ErrSecretUnreachable = errors.New(
	"that secret cannot be broken reversibly where it lives",
)

type SecretPlan struct {
	Mutation secretfile.Mutation `json:"mutation"`
	Mount    dockerx.Mount       `json:"mount"`
	Nonce    string              `json:"nonce"`
	Owner    string              `json:"owner,omitempty"`

	Before int64 `json:"before"`
}

func SecretKind(kind secretfile.Kind) string {
	return KindSecretPrefix + string(kind)
}

type secretMutator struct {
	kind secretfile.Kind
}

func init() {
	for _, name := range secretfile.Kinds() {
		kind := secretfile.Kind(name)
		registry[SecretKind(kind)] = secretMutator{kind: kind}
	}
}

func (m secretMutator) Describe(env Env, _ dockerx.Target) string {
	path := string(m.kind)
	mount := ""

	if env.SecretPlan != nil {
		path = env.SecretPlan.Mutation.Path
		mount = env.SecretPlan.Mount.Destination
	}

	return fmt.Sprintf(
		describeSecret,
		secretfile.Describe(m.kind, path),
		mount,
	)
}

func (m secretMutator) Plan(
	ctx context.Context,
	env Env,
	target dockerx.Target,
) (json.RawMessage, error) {
	if env.SecretPlan == nil {
		return nil, fmt.Errorf(
			errNoSecretPlan,
			ErrNoSecretPlan,
			SecretKind(m.kind),
		)
	}

	plan := env.SecretPlan

	if plan.Mutation.Path == "" {
		return nil, fmt.Errorf(
			errNoSecretPlan,
			ErrNoSecretPlan,
			SecretKind(m.kind),
		)
	}

	if plan.Mutation.Kind != m.kind {
		return nil, fmt.Errorf(
			errWrongTrapKind,
			ErrTrapMismatch,
			plan.Mutation.Kind,
			m.kind,
		)
	}

	if err := plan.Mutation.Validate(); err != nil {
		return nil, err
	}

	if dockerx.FileLevelMount(plan.Mount, plan.Mutation.Path) {
		return nil, fmt.Errorf(
			errSecretIsMountPoint,
			ErrSecretUnreachable,
			plan.Mutation.Path,
		)
	}

	if m.kind == secretfile.Unreadable {
		if refusal := dockerx.RefuseUnreadable(target); refusal != nil {
			return nil, refusal
		}
	}

	if err := env.Docker.RefuseSharedSecret(
		ctx,
		target,
		plan.Mount,
		plan.Mutation.Path,
	); err != nil {
		return nil, err
	}

	stat, err := env.Docker.StatSecret(ctx, target.ID, plan.Mutation.Path)
	if err != nil {
		return nil, err
	}

	if !stat.Exists {
		return nil, fmt.Errorf(
			errNoSecretThere,
			ErrNoSecretPlan,
			plan.Mutation.Path,
			target.Name,
		)
	}

	plan.Before = stat.Size
	mode := stat.Mode & modeBits
	plan.Mutation.OriginalMode = &mode
	plan.Mutation.OriginalSize = &stat.Size
	plan.Owner = journal.NewID()

	return journal.EncodePayload(*plan)
}

func (m secretMutator) Apply(
	ctx context.Context,
	env Env,
	_ dockerx.Target,
	raw json.RawMessage,
) error {
	var plan SecretPlan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return err
	}

	_, err := env.Docker.RunMutator(ctx, dockerx.MutatorSpec{
		Owner: plan.Owner,
		Mount: plan.Mount,
		Nonce: plan.Nonce,
		Args:  mutateArgs(plan, false),
	})

	return err
}

func (m secretMutator) Confirm(
	ctx context.Context,
	env Env,
	target dockerx.Target,
) (string, bool, error) {
	if env.SecretPlan == nil {
		return "", false, fmt.Errorf(
			errNoSecretPlan,
			ErrNoSecretPlan,
			SecretKind(m.kind),
		)
	}

	plan := env.SecretPlan

	stat, err := env.Docker.StatSecret(ctx, target.ID, plan.Mutation.Path)
	if err != nil {
		return "", false, err
	}

	switch m.kind {
	case secretfile.Missing:
		if stat.Exists {
			return "", false, nil
		}

		return fmt.Sprintf(confirmMissing, plan.Mutation.Path), true, nil

	case secretfile.Empty:
		if !plan.sameMode(stat) || stat.Size != 0 {
			return "", false, nil
		}

		return fmt.Sprintf(confirmEmpty, plan.Mutation.Path), true, nil

	case secretfile.Truncated:
		if !plan.sameMode(stat) || stat.Size == 0 ||
			stat.Size >= plan.Before {
			return "", false, nil
		}

		return fmt.Sprintf(
			confirmTruncated,
			plan.Mutation.Path,
			stat.Size,
			plan.Before,
		), true, nil

	case secretfile.Unreadable:
		if !stat.Exists || stat.Mode&readableBits != 0 {
			return "", false, nil
		}

		return fmt.Sprintf(
			confirmUnreadable,
			plan.Mutation.Path,
			stat.Mode&modeBits,
		), true, nil

	default:
		return "", false, nil
	}
}

func (p SecretPlan) sameMode(stat dockerx.SecretStat) bool {
	return stat.Exists && p.Mutation.OriginalMode != nil &&
		stat.Mode&modeBits == *p.Mutation.OriginalMode
}

func (m secretMutator) Revert(
	ctx context.Context,
	env Env,
	record journal.Record,
) error {
	var plan SecretPlan

	if len(record.Payload) == 0 {
		return fmt.Errorf(
			errNoSecretPlan,
			ErrNoSecretPlan,
			SecretKind(m.kind),
		)
	}

	if err := record.DecodePayload(&plan); err != nil {
		return err
	}

	if env.Docker == nil {
		return fmt.Errorf(
			errNoSecretPlan,
			ErrNoSecretPlan,
			SecretKind(m.kind),
		)
	}

	if err := env.Docker.RemoveMutators(ctx, plan.Owner); err != nil {
		return err
	}

	_, err := env.Docker.RunMutator(ctx, dockerx.MutatorSpec{
		Owner: plan.Owner,
		Mount: plan.Mount,
		Nonce: plan.Nonce,
		Args:  mutateArgs(plan, true),
	})

	return err
}

func mutateArgs(plan SecretPlan, restore bool) []string {
	args := []string{
		mutateVerb,
		applyPath, plan.Mutation.Path,
		applyAside, plan.Mutation.Aside,
		applyMode, string(plan.Mutation.Kind),
	}

	if plan.Mutation.Bytes > 0 {
		args = append(
			args,
			applyBytes,
			fmt.Sprintf(bytesFormat, plan.Mutation.Bytes),
		)
	}
	if plan.Mutation.OriginalMode != nil {
		args = append(
			args, "--original-mode", fmt.Sprint(*plan.Mutation.OriginalMode),
		)
	}
	if plan.Mutation.OriginalSize != nil {
		args = append(
			args, "--original-size", fmt.Sprint(*plan.Mutation.OriginalSize),
		)
	}

	if restore {
		args = append(args, applyBack)
	}

	return args
}

func NeedsSecret(kind string) bool {
	mutator, ok := registry[kind]
	if !ok {
		return false
	}

	_, isSecret := mutator.(secretMutator)

	return isSecret
}

func (secretMutator) Prefix() string { return KindSecretPrefix }
