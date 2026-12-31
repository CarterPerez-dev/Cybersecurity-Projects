/*
©AngelaMos | 2026
refuse_fault.go

Refusals that only some faults need, after Refuse() has accepted the target

A container that one of them turns down is still a good target for other faults.
khaos changes the volume or directory behind a mount, so a secret needs the
consent of every running container that mounts it.

Key exports:
  RefuseStop - Docker would delete it, move its port or never be done stopping
  RefuseUnreadable - It starts as root with DAC_OVERRIDE, which ignores modes
  RefuseSharedSecret - Another container without consent has the same secret

Connects to:
  envfault.go, session.go (run), experiment.go (cli) - want to stop a container
  secretfault.go - wants to break a secret
  refuse.go - has Refusal, and the checks that every fault needs
*/

package dockerx

import (
	"context"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/moby/moby/api/types/container"
)

const (
	PredicateAutoRemove    = "removed-when-stopped"
	PredicateFloatingPort  = "host-port-assigned-at-start"
	PredicateUnlimitedStop = "no-stop-timeout"
	PredicateStartsAsRoot  = "starts-as-root"
	PredicateSharedSecret  = "secret-shared-with-peer"

	rootUser      = "root"
	userGroupSep  = ":"
	peerSeparator = ", "
)

func RefuseStop(t Target) *Refusal {
	switch {
	case t.AutoRemove:
		return refuse(
			PredicateAutoRemove,
			t,
			"the container was started with --rm, and this fault has to stop it: the daemon would delete it, together with its anonymous volumes, and there would be nothing left to restore",
			"start it without --rm, or use a fault that leaves the container running",
		)

	case len(t.FloatingPorts) > 0:
		return refuse(
			PredicateFloatingPort,
			t,
			"the daemon picks the host port of "+strings.Join(
				t.FloatingPorts,
				peerSeparator,
			)+" each time the container starts, and this fault has to stop it: the port would move, and khaos could not give the old one back",
			"publish one fixed host port, such as 127.0.0.1:41234:8080, and recreate the container",
		)

	case t.UnlimitedStop:
		return refuse(
			PredicateUnlimitedStop,
			t,
			"the container has no limit on how long a stop may take, and this fault has to stop it: khaos could not tell when that stop was over, and the daemon does not take one back",
			"give it a stop timeout of zero or more seconds and recreate it",
		)
	}

	return nil
}

func RefuseUnreadable(t Target) *Refusal {
	kept := !holds(t.DroppedCapabilities, capAll, capDACOverride) ||
		holds(t.Capabilities, capDACOverride)

	if !startsAsRoot(t.User) || !kept {
		return nil
	}

	return refuse(
		PredicateStartsAsRoot,
		t,
		"the container starts as root with DAC_OVERRIDE, which reads a file whatever its mode is, so making the secret unreadable would change nothing. khaos cannot see whether the service gives root up on its own",
		"use credential.secret_file_empty, credential.secret_file_truncated or credential.secret_file_missing, which root does notice, or run the service as another user",
	)
}

func startsAsRoot(user string) bool {
	name, _, _ := strings.Cut(user, userGroupSep)
	if name == "" || name == rootUser {
		return true
	}

	id, err := strconv.Atoi(name)

	return err == nil && id == 0
}

func holds(capabilities []string, wanted ...string) bool {
	return slices.ContainsFunc(capabilities, func(each string) bool {
		return slices.Contains(wanted, capabilityName(each))
	})
}

func capabilityName(raw string) string {
	return strings.TrimPrefix(
		strings.ToUpper(strings.TrimSpace(raw)),
		capPrefix,
	)
}

func (c *Client) RefuseSharedSecret(
	ctx context.Context,
	t Target,
	m Mount,
	path string,
) error {
	all, err := c.list(ctx, nil)
	if err != nil {
		return err
	}

	peers := secretPeersOf(all, t.ID, m, path)
	if len(peers) == 0 {
		return nil
	}

	names := strings.Join(peers, peerSeparator)

	return refuse(
		PredicateSharedSecret,
		t,
		"breaking "+path+" would also break it for "+names+", which never consented to that",
		"stop "+names+" for the run, add the consent label there so you are breaking both deliberately, or give this service a copy of the secret that nothing else mounts",
	)
}

func secretPeersOf(
	all []container.Summary,
	targetID string,
	m Mount,
	path string,
) []string {
	file := filepath.Join(m.Source, strings.TrimPrefix(path, m.Destination))
	peers := []string{}

	for _, summary := range all {
		if summary.ID == targetID || !started(summary.State) ||
			summary.Labels[LabelConsent] == ConsentValue {
			continue
		}

		if slices.ContainsFunc(
			summary.Mounts,
			func(point container.MountPoint) bool {
				return m.Name != "" && point.Name == m.Name ||
					point.Source != "" &&
						within(filepath.Clean(point.Source), file)
			},
		) {
			peers = append(peers, displayName(summary))
		}
	}

	return peers
}

func started(state container.ContainerState) bool {
	switch state {
	case container.StateRunning, container.StatePaused,
		container.StateRestarting:
		return true
	default:
		return false
	}
}
