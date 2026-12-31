/*
©AngelaMos | 2026
leftbehind.go

Says what stays changed at a target when nobody reverts a fault

`khaos reclaim --forget` settles a fault without undoing it and prints this. The
text comes from the journal alone, because the container or the database may be
gone by then. The journal does not say how far an interrupted fault got, so most
of the texts say what may have happened. For a fault that ends together with
khaos the text is empty.

Connects to:
  registry.go, credfault.go, envfault.go and others - have the payloads it reads
  reclaim.go (cli) - prints the text
*/

package inject

import (
	"cmp"
	"fmt"
	"strings"

	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const (
	leftSecret = "the original of %s is still beside it as %s, in %s"
	leftMinted = "the role %s, which khaos created, is still on the %s at %s"
	leftRole   = "the role %s on the %s at %s still carries khaos's %s fault"

	leftUnset    = "the original %s may still be stopped under the name %s, while a copy without %s runs in its place"
	leftEmpty    = "the original %s may still be stopped under the name %s, while a copy whose %s is empty runs in its place"
	leftDetached = "%s may still be detached from %s"
	leftPaused   = "%s may still be paused"
	leftStopped  = "%s may still be stopped"
	leftResolver = "khaos's resolver on the network %s may still answer with its %s fault"

	networkSep = ", "
)

func LeftBehind(record journal.Record) string {
	target := record.TargetName

	switch registry[record.Kind].(type) {
	case secretMutator:
		return left(record, func(plan SecretPlan) string {
			return fmt.Sprintf(
				leftSecret,
				plan.Mutation.Path,
				plan.Mutation.Aside,
				cmp.Or(plan.Mount.Name, plan.Mount.Source),
			)
		})

	case credMutator, credentialTier:
		return left(record, leftOnTheEngine)

	case envMutator:
		return left(record, func(plan EnvPlan) string {
			copied := leftUnset
			if plan.Kind == EnvEmpty {
				copied = leftEmpty
			}

			return fmt.Sprintf(copied, target, plan.Held, plan.Variable)
		})

	case disconnectMutator:
		return left(record, func(payload disconnectPayload) string {
			networks := make([]string, 0, len(payload.Attachments))
			for _, entry := range payload.Attachments {
				networks = append(networks, entry.Network)
			}

			return fmt.Sprintf(
				leftDetached, target, strings.Join(networks, networkSep),
			)
		})

	case pauseMutator:
		return left(record, func(before pausePayload) string {
			if before.AlreadyPaused {
				return ""
			}

			return fmt.Sprintf(leftPaused, target)
		})

	case restartMutator:
		return left(record, func(before RestartPayload) string {
			if !before.WasRunning {
				return ""
			}

			return fmt.Sprintf(leftStopped, target)
		})

	case dnsMutator:
		return left(record, func(payload dnsPayload) string {
			return fmt.Sprintf(
				leftResolver, payload.Network, payload.Trap.Kind,
			)
		})

	default:
		return ""
	}
}

func left[Payload any](
	record journal.Record,
	describe func(Payload) string,
) string {
	var payload Payload
	if record.DecodePayload(&payload) != nil {
		return ""
	}

	return describe(payload)
}

func leftOnTheEngine(payload credPayload) string {
	role, plan := payload.Trap.Role, payload.Plan
	if payload.Trap.Minted {
		return fmt.Sprintf(leftMinted, role, plan.Engine, plan.Address)
	}

	return fmt.Sprintf(
		leftRole, role, plan.Engine, plan.Address, payload.Trap.Kind,
	)
}
