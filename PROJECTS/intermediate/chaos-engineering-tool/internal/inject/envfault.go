/*
©AngelaMos | 2026
envfault.go

Replaces a container with a copy that lacks one variable, or has it empty

khaos stops the container, renames it and starts a copy with another environment
in its place. The revert removes the copy and renames the original back, so its
volumes, logs and ID survive. The journal is written before the copy exists, so
after a crash khaos knows only its name. It removes a container only if its
label khaos.replacement has the owner ID from the journal, not the mutation ID.

Key exports:
  EnvPlan - The variable, and how the revert finds the original again
  EnvKind, ValidEnvKind - EnvUnset or EnvEmpty, and a check for any other name
  EnvFaultKind, NeedsEnv - The kind of such a fault, and whether a kind is one

Connects to:
  recreate.go - reads, renames, copies and removes containers
  refuse_fault.go - RefuseStop() refuses what could not be stopped and restored
  env.go - has the two experiments, which also name the variable
  session.go (run) - settles the fault if the original no longer exists
*/

package inject

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

type EnvKind string

const (
	EnvUnset EnvKind = "unset"

	EnvEmpty EnvKind = "empty"

	KindEnvPrefix    = "env-"
	ReplacementLabel = "khaos.replacement"

	errNoEnvPlan = "%w: %s needs to be told which variable to take away"

	errUnknownEnvKind = "%w: %q (known environment faults: %s)"

	describeEnvUnset = "replace %s with a container on the same volumes that does not carry %s at all, keeping the original aside so the revert is a rename rather than a rebuild"

	describeEnvEmpty = "replace %s with a container on the same volumes whose %s is present and EMPTY, which os.Getenv cannot tell from absent"

	confirmEnvUnset = "the replacement's own environment no longer carries %s, and the original is held as %s"

	errNoVariableThere = "%w: %s does not carry %s in its environment, so there is nothing for khaos to take away. It carries: %s"

	errImageWouldRestore = "%w: %s is defined by the IMAGE %s as well as by the container, so a replacement created without it gets the image's value back and khaos would report a fault the daemon had undone. Use the empty-value fault, which shadows it instead, or target a service that does not bake it in"

	confirmEnvEmpty = "the replacement's own environment carries %s as an empty value, read from the LAST occurrence the way the process reads it"
)

var ErrNoEnvPlan = errors.New(
	"this mutation has no environment variable to act on",
)

var ErrUnknownEnvKind = errors.New(
	"no environment fault is registered under that name",
)

var errNotOurs = errors.New("not owned by this mutation; refusing removal")

func EnvKinds() []string {
	return []string{string(EnvEmpty), string(EnvUnset)}
}

func EnvFaultKind(kind EnvKind) string {
	return KindEnvPrefix + string(kind)
}

type EnvPlan struct {
	Kind     EnvKind `json:"kind"`
	Variable string  `json:"variable"`

	Held string `json:"held"`

	OriginalID string `json:"original_id"`
	ReplacedID string `json:"replaced_id,omitempty"`
	Owner      string `json:"owner,omitempty"`
}

type envMutator struct {
	kind EnvKind
}

func init() {
	for _, name := range EnvKinds() {
		kind := EnvKind(name)
		registry[EnvFaultKind(kind)] = envMutator{kind: kind}
	}
}

func (m envMutator) Describe(env Env, target dockerx.Target) string {
	variable := ""
	if env.EnvPlan != nil {
		variable = env.EnvPlan.Variable
	}
	if variable == "" {
		variable = string(m.kind)
	}

	if m.kind == EnvEmpty {
		return fmt.Sprintf(describeEnvEmpty, target.Name, variable)
	}

	return fmt.Sprintf(describeEnvUnset, target.Name, variable)
}

func (m envMutator) Plan(
	ctx context.Context,
	env Env,
	target dockerx.Target,
) (json.RawMessage, error) {
	if env.EnvPlan == nil || env.EnvPlan.Variable == "" {
		return nil, fmt.Errorf(
			errNoEnvPlan,
			ErrNoEnvPlan,
			EnvFaultKind(m.kind),
		)
	}

	plan := env.EnvPlan

	if plan.Kind != m.kind {
		return nil, fmt.Errorf(
			errWrongTrapKind,
			ErrTrapMismatch,
			plan.Kind,
			m.kind,
		)
	}

	if refusal := dockerx.RefuseStop(target); refusal != nil {
		return nil, refusal
	}

	spec, err := env.Docker.Capture(ctx, target.ID)
	if err != nil {
		return nil, err
	}

	if _, carried := dockerx.EnvValue(
		spec.Config.Env,
		plan.Variable,
	); !carried {
		return nil, fmt.Errorf(
			errNoVariableThere,
			dockerx.ErrVariableAbsent,
			target.Name,
			plan.Variable,
			strings.Join(dockerx.Variables(spec.Config.Env), ", "),
		)
	}

	if m.kind == EnvUnset {
		imageEnv, err := env.Docker.ImageEnv(ctx, spec.ImageID)
		if err != nil {
			return nil, err
		}

		if dockerx.ImageDefines(imageEnv, plan.Variable) {
			return nil, fmt.Errorf(
				errImageWouldRestore,
				dockerx.ErrImageDefinesVariable,
				plan.Variable,
				spec.Config.Image,
			)
		}
	}

	plan.Held = dockerx.HeldName(spec.Name)
	plan.OriginalID = target.ID
	plan.Owner = journal.NewID()

	return journal.EncodePayload(*plan)
}

func (m envMutator) Apply(
	ctx context.Context,
	env Env,
	target dockerx.Target,
	raw json.RawMessage,
) error {
	var plan EnvPlan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return err
	}

	spec, err := env.Docker.Capture(ctx, target.ID)
	if err != nil {
		return err
	}

	environ := m.replacement(spec.Config.Env, plan.Variable)
	spec.Config.Labels = maps.Clone(spec.Config.Labels)
	if spec.Config.Labels == nil {
		spec.Config.Labels = map[string]string{}
	}
	spec.Config.Labels[ReplacementLabel] = plan.Owner

	if err := env.Docker.Stop(ctx, target.ID); err != nil {
		return err
	}

	if err := env.Docker.Rename(ctx, target.ID, plan.Held); err != nil {
		return err
	}

	replaced, err := env.Docker.Recreate(ctx, spec, environ)
	if err != nil {
		return err
	}

	if env.EnvPlan != nil {
		env.EnvPlan.Held = plan.Held
		env.EnvPlan.OriginalID = plan.OriginalID
		env.EnvPlan.ReplacedID = replaced
	}

	return nil
}

func (m envMutator) replacement(environ []string, variable string) []string {
	if m.kind == EnvEmpty {
		return dockerx.ShadowedEmpty(environ, variable)
	}

	value, _ := dockerx.EnvValue(environ, variable)

	held := dockerx.HeldFor(variable) + "=" + value

	return append(
		dockerx.WithoutVariable(environ, variable),
		held,
	)
}

func (m envMutator) Confirm(
	ctx context.Context,
	env Env,
	target dockerx.Target,
) (string, bool, error) {
	if env.EnvPlan == nil {
		return "", false, fmt.Errorf(
			errNoEnvPlan,
			ErrNoEnvPlan,
			EnvFaultKind(m.kind),
		)
	}

	plan := env.EnvPlan

	environ, err := env.Docker.ContainerEnv(ctx, m.subject(plan, target))
	if err != nil {
		return "", false, err
	}

	value, carried := environ[plan.Variable]

	if m.kind == EnvEmpty {
		if !carried || value != "" {
			return "", false, nil
		}

		return fmt.Sprintf(confirmEnvEmpty, plan.Variable), true, nil
	}

	if carried {
		return "", false, nil
	}

	if _, held := environ[dockerx.HeldFor(plan.Variable)]; !held {
		return "", false, nil
	}

	return fmt.Sprintf(
		confirmEnvUnset,
		plan.Variable,
		dockerx.HeldFor(plan.Variable),
	), true, nil
}

func (m envMutator) subject(plan *EnvPlan, target dockerx.Target) string {
	if plan.ReplacedID != "" {
		return plan.ReplacedID
	}

	return target.ID
}

func (m envMutator) Revert(
	ctx context.Context,
	env Env,
	record journal.Record,
) error {
	var plan EnvPlan

	if len(record.Payload) == 0 {
		return fmt.Errorf(
			errNoEnvPlan,
			ErrNoEnvPlan,
			EnvFaultKind(m.kind),
		)
	}

	if err := record.DecodePayload(&plan); err != nil {
		return err
	}

	if env.EnvPlan != nil && env.EnvPlan.ReplacedID != "" {
		plan.ReplacedID = env.EnvPlan.ReplacedID
	}

	if env.Docker == nil || plan.Held == "" || plan.OriginalID == "" {
		return fmt.Errorf(errNoEnvPlan, ErrNoEnvPlan, EnvFaultKind(m.kind))
	}

	original := strings.TrimSuffix(plan.Held, dockerx.HeldSuffix)

	replaced := plan.ReplacedID
	if replaced == "" {
		replaced = original
	}

	spec, err := env.Docker.Capture(ctx, plan.OriginalID)
	gone := errors.Is(err, dockerx.ErrContainerGone)
	if err != nil && !gone {
		return err
	}

	removal := m.removeReplacement(ctx, env, plan, replaced)

	if gone && (removal == nil || errors.Is(removal, errNotOurs)) {
		return err
	}
	if removal != nil {
		return removal
	}

	if spec.Name != original {
		if spec.Name != plan.Held {
			return fmt.Errorf(
				"original container %s was renamed to %q outside this mutation",
				plan.OriginalID, spec.Name,
			)
		}
		if err := env.Docker.Rename(
			ctx, plan.OriginalID, original,
		); err != nil {
			return err
		}
	}

	return env.Docker.Start(ctx, plan.OriginalID)
}

func NeedsEnv(kind string) bool {
	mutator, ok := registry[kind]
	if !ok {
		return false
	}

	_, isEnv := mutator.(envMutator)

	return isEnv
}

func ValidEnvKind(kind EnvKind) error {
	if slices.Contains(EnvKinds(), string(kind)) {
		return nil
	}

	return fmt.Errorf(
		errUnknownEnvKind,
		ErrUnknownEnvKind,
		kind,
		strings.Join(EnvKinds(), ", "),
	)
}

func (envMutator) Prefix() string { return KindEnvPrefix }

func (m envMutator) removeReplacement(
	ctx context.Context,
	env Env,
	plan EnvPlan,
	ref string,
) error {
	id, err := env.Docker.Identify(ctx, ref)

	switch {
	case errors.Is(err, dockerx.ErrContainerGone):
		return nil
	case err != nil:
		return err
	case id == plan.OriginalID:
		return nil
	}
	spec, err := env.Docker.Capture(ctx, id)
	if errors.Is(err, dockerx.ErrContainerGone) {
		return nil
	}
	if err != nil {
		return err
	}
	if plan.Owner == "" || spec.Config.Labels[ReplacementLabel] != plan.Owner {
		return fmt.Errorf("container %s at %q is %w", id, ref, errNotOurs)
	}

	return env.Docker.Remove(ctx, id)
}
