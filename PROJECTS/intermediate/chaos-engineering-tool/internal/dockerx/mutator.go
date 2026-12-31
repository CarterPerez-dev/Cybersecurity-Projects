/*
©AngelaMos | 2026
mutator.go

Runs khaos's own binary in a short-lived container, to break or restore a secret

The helper gets the one mount that has the secret, and no network. It mounts it
for writing even if the target cannot write there, because read-only belongs to
the target's mount and not to the volume. It keeps two capabilities. With
DAC_OVERRIDE it opens a secret that only the user of the service may read, and
with FOWNER it changes the mode of a file that belongs to somebody else.

Key exports:
  RunMutator, RemoveMutators - Run a helper, and remove what a crash left
  MountFor, FileLevelMount - Find the mount of a path, or see if the path is one
  StatSecret - Size, mode and link of the file, as the target sees it

Connects to:
  secretfault.go - breaks and restores a secret with a helper
  secretcmd.go - runs inside the helper, and only if MutatorNonce is set
  resolver.go - has ImportResolverImage(), for the image
  experiment.go (cli) - calls MountFor() before anything is measured
*/

package dockerx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

const (
	MutatorLabel = "khaos.mutator"
	MutatorValue = "true"
	MutatorOwner = "khaos.mutator.owner"

	MutatorNonce = "KHAOS_MUTATOR_NONCE"

	mutatorPrefix     = "khaos-mutator-"
	mutatorNetwork    = "none"
	mutatorWait       = 30 * time.Second
	logTail           = "20"
	mutatorNonceBytes = 6

	capAll         = "ALL"
	capDACOverride = "DAC_OVERRIDE"
	capFileOwner   = "FOWNER"

	errMutatorCreate = "create the mutator container for %s: %w"
	errMutatorStart  = "start the mutator container for %s: %w"
	errMutatorWait   = "wait for the mutator container for %s: %w"
	errMutatorFailed = "the mutator container exited %d: %s"
	errNoMount       = "%w: %s is not inside any mount of %s, so khaos cannot reach it from a helper and could not restore it from a cold start either. Deliver the secret on a volume or a bind-mounted directory"
	errStatSecret    = "read %s back from the container: %w"
	errTmpfsMount    = "%w: %s is on a tmpfs mount, which is private to the container, so khaos can neither reach it from a helper nor put the original back after the run"
)

var ErrUnreachableSecret = errors.New(
	"that path is not somewhere khaos can act and then undo",
)

type Mount struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	ReadWrite   bool   `json:"read_write"`
	Name        string `json:"name,omitempty"`
}

type MutatorSpec struct {
	Owner string
	Mount Mount
	Nonce string
	Args  []string
}

func MountFor(target Target, path string) (Mount, error) {
	best := Mount{}

	for _, candidate := range target.Mounts {
		if candidate.Destination == "" {
			continue
		}
		if !within(candidate.Destination, path) {
			continue
		}
		if len(candidate.Destination) <= len(best.Destination) {
			continue
		}

		best = candidate
	}

	if best.Destination == "" {
		return Mount{}, fmt.Errorf(
			errNoMount,
			ErrUnreachableSecret,
			path,
			target.Name,
		)
	}

	if best.Type == tmpfsType {
		return Mount{}, fmt.Errorf(
			errTmpfsMount,
			ErrUnreachableSecret,
			path,
		)
	}

	return best, nil
}

func FileLevelMount(m Mount, path string) bool {
	return m.Destination == path
}

func within(dir, path string) bool {
	if dir == path {
		return true
	}

	if !strings.HasSuffix(dir, pathSeparator) {
		dir += pathSeparator
	}

	return strings.HasPrefix(path, dir)
}

func (c *Client) RunMutator(
	ctx context.Context,
	spec MutatorSpec,
) (string, error) {
	image, err := c.ImportResolverImage(ctx)
	if err != nil {
		return "", err
	}

	request, err := mutatorRequest(image, spec)
	if err != nil {
		return "", err
	}

	id, err := c.create(ctx, request)
	if id != "" {
		defer func() { _ = c.Remove(context.WithoutCancel(ctx), id) }()
	}
	if err != nil {
		return "", fmt.Errorf(errMutatorCreate, spec.Mount.Destination, err)
	}

	if _, err := c.api.ContainerStart(
		ctx,
		id,
		client.ContainerStartOptions{},
	); err != nil {
		return "", fmt.Errorf(errMutatorStart, spec.Mount.Destination, err)
	}

	code, err := c.awaitMutator(ctx, id)
	if err != nil {
		return "", fmt.Errorf(errMutatorWait, spec.Mount.Destination, err)
	}

	output := c.mutatorLogs(ctx, id)

	if code != 0 {
		return output, fmt.Errorf(errMutatorFailed, code, output)
	}

	return output, nil
}

func mutatorRequest(
	image string,
	spec MutatorSpec,
) (client.ContainerCreateOptions, error) {
	suffix, err := mutatorSuffix()
	if err != nil {
		return client.ContainerCreateOptions{}, err
	}

	return client.ContainerCreateOptions{
		Name: mutatorPrefix + suffix,
		Config: &container.Config{
			Image: image,
			Cmd:   spec.Args,
			Env:   []string{MutatorNonce + "=" + spec.Nonce},
			Labels: map[string]string{
				MutatorLabel: MutatorValue,
				MutatorOwner: spec.Owner,
			},
		},
		HostConfig: &container.HostConfig{
			Mounts: []mount.Mount{{
				Type:     mount.Type(spec.Mount.Type),
				Source:   mutatorSource(spec.Mount),
				Target:   spec.Mount.Destination,
				ReadOnly: false,
			}},
			NetworkMode: mutatorNetwork,

			CapDrop: []string{capAll},
			CapAdd:  []string{capDACOverride, capFileOwner},
			RestartPolicy: container.RestartPolicy{
				Name: container.RestartPolicyDisabled,
			},
		},
		NetworkingConfig: &network.NetworkingConfig{},
	}, nil
}

func mutatorSuffix() (string, error) {
	buffer := make([]byte, mutatorNonceBytes)
	if _, err := rand.Read(buffer); err != nil {
		return "", err
	}

	return hex.EncodeToString(buffer), nil
}

func mutatorSource(m Mount) string {
	if m.Type == string(mount.TypeVolume) && m.Name != "" {
		return m.Name
	}

	return m.Source
}

func (c *Client) awaitMutator(
	ctx context.Context,
	containerID string,
) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, mutatorWait)
	defer cancel()

	waiting := c.api.ContainerWait(
		ctx,
		containerID,
		client.ContainerWaitOptions{
			Condition: container.WaitConditionNotRunning,
		},
	)

	select {
	case result := <-waiting.Result:
		if result.Error != nil {
			return result.StatusCode, errors.New(result.Error.Message)
		}
		return result.StatusCode, nil
	case err := <-waiting.Error:
		return 0, err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (c *Client) mutatorLogs(ctx context.Context, containerID string) string {
	logs, err := c.api.ContainerLogs(
		ctx,
		containerID,
		client.ContainerLogsOptions{
			ShowStdout: true,
			ShowStderr: true,
			Tail:       logTail,
		},
	)
	if err != nil {
		return ""
	}
	defer func() { _ = logs.Close() }()

	body, err := io.ReadAll(logs)
	if err != nil {
		return ""
	}

	return strings.TrimSpace(printable(string(body)))
}

func printable(raw string) string {
	var out strings.Builder

	for _, r := range raw {
		if r == '\n' || r == '\t' || (r >= ' ' && r != '\x7f') {
			out.WriteRune(r)
		}
	}

	return out.String()
}

func (c *Client) RemoveMutators(ctx context.Context, owner string) error {
	if owner == "" {
		return nil
	}

	left, err := c.list(
		ctx,
		make(client.Filters).Add(filterLabelKey, MutatorOwner+"="+owner),
	)
	if err != nil {
		return err
	}

	for _, helper := range left {
		if err := c.Remove(ctx, helper.ID); err != nil {
			return err
		}
	}

	return nil
}

type SecretStat struct {
	Exists bool
	Size   int64
	Mode   uint32
	Link   string
}

func (c *Client) StatSecret(
	ctx context.Context,
	containerID, path string,
) (SecretStat, error) {
	result, err := c.api.ContainerStatPath(
		ctx,
		containerID,
		client.ContainerStatPathOptions{Path: path},
	)
	if err != nil {
		if errdefs.IsNotFound(err) {
			return SecretStat{}, nil
		}

		return SecretStat{}, fmt.Errorf(errStatSecret, path, c.classify(err))
	}

	return SecretStat{
		Exists: true,
		Size:   result.Stat.Size,
		Mode:   uint32(result.Stat.Mode),
		Link:   result.Stat.LinkTarget,
	}, nil
}
