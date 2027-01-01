/*
©AngelaMos | 2026
discover.go

Finds the containers that have the khaos.target label, and describes them

Targets() takes any value of that label and leaves it to Refuse() to judge it.
Docker lists a tmpfs that was made with --tmpfs or Compose's tmpfs: key only in
the host configuration and not among the mounts, so targetFrom() reads both. A
running container without consent that uses the network of another one is noted
there, because a fault would hit it as well.

Key exports:
  Targets, Lookup, Accept - List them, find one by name, and check it as well

Connects to:
  target.go, refuse.go - what a Target has, and the checks that Accept() makes
  injector.go, inject.go (cli), experiment.go (cli) - accept the target of a run
  targets.go, rangecmd.go, rangelab.go - list the targets
  mutator.go, refuse_fault.go - look for other containers with list()
*/

package dockerx

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
)

const (
	filterLabel  = "label"
	namePrefix   = "/"
	minIDPrefix  = 4
	errListFmt   = "list containers: %w"
	errInspect   = "inspect %s: %w"
	errNoMatch   = "no consenting target named %q (run `khaos targets` to see what is available)"
	errAmbiguous = "%q matches %d targets, name one exactly: %s"
	errShortName = "a target name must be at least %d characters"
)

var (
	ErrNoHostConfig = errors.New(
		"the daemon returned a container with no host configuration, so khaos cannot tell whether it is safe to touch",
	)
	ErrEmptyName = errors.New("a target name is required")
)

func (c *Client) Targets(ctx context.Context, filter Filter) ([]Target, error) {
	consenting, err := c.list(
		ctx,
		make(client.Filters).Add(filterLabel, LabelConsent),
	)
	if err != nil {
		return nil, err
	}

	peers, err := c.namespacePeers(ctx)
	if err != nil {
		return nil, err
	}

	targets := make([]Target, 0, len(consenting))
	for _, summary := range consenting {
		target, err := c.inspect(ctx, summary.ID)
		if err != nil {
			return nil, err
		}
		if filter.Project != "" && target.Project != filter.Project {
			continue
		}
		target.NamespacePeers = peers[target.ID]
		targets = append(targets, target)
	}

	slices.SortFunc(targets, func(a, b Target) int {
		return cmp.Or(
			cmp.Compare(a.Project, b.Project),
			cmp.Compare(a.Name, b.Name),
		)
	})

	return targets, nil
}

func (c *Client) Lookup(
	ctx context.Context,
	name string,
	filter Filter,
) (Target, error) {
	if strings.TrimSpace(name) == "" {
		return Target{}, ErrEmptyName
	}

	if len(name) < minIDPrefix {
		return Target{}, fmt.Errorf(errShortName, minIDPrefix)
	}

	targets, err := c.Targets(ctx, filter)
	if err != nil {
		return Target{}, err
	}

	var matches []Target
	for _, t := range targets {
		if t.Name == name || t.Service == name ||
			strings.HasPrefix(t.ID, name) {
			matches = append(matches, t)
		}
	}

	switch len(matches) {
	case 0:
		return Target{}, fmt.Errorf(errNoMatch, name)
	case 1:
		return matches[0], nil
	default:
		return Target{}, fmt.Errorf(
			errAmbiguous,
			name,
			len(matches),
			joinNames(matches),
		)
	}
}

func (c *Client) Accept(
	ctx context.Context,
	name string,
	filter Filter,
	guard Guard,
) (Target, error) {
	target, err := c.Lookup(ctx, name, filter)
	if err != nil {
		return Target{}, err
	}

	if refusal := Refuse(target, guard); refusal != nil {
		return Target{}, refusal
	}

	return target, nil
}

func (c *Client) list(
	ctx context.Context,
	filters client.Filters,
) ([]container.Summary, error) {
	listed, err := c.api.ContainerList(
		ctx,
		client.ContainerListOptions{All: true, Filters: filters},
	)
	if err != nil {
		return nil, fmt.Errorf(errListFmt, err)
	}
	return listed.Items, nil
}

func (c *Client) namespacePeers(
	ctx context.Context,
) (map[string][]string, error) {
	all, err := c.list(ctx, nil)
	if err != nil {
		return nil, err
	}

	return namespacePeersOf(all), nil
}

func namespacePeersOf(all []container.Summary) map[string][]string {
	byName := make(map[string]string, len(all))
	for _, summary := range all {
		for _, name := range summary.Names {
			byName[strings.TrimPrefix(name, namePrefix)] = summary.ID
		}
	}

	peers := make(map[string][]string)
	for _, summary := range all {
		if summary.State != container.StateRunning ||
			summary.Labels[LabelConsent] == ConsentValue {
			continue
		}
		reference, ok := strings.CutPrefix(
			summary.HostConfig.NetworkMode,
			NetworkModeContainerPfx,
		)
		if !ok {
			continue
		}

		host := reference
		if resolved, found := byName[reference]; found {
			host = resolved
		} else {
			for _, candidate := range all {
				if strings.HasPrefix(candidate.ID, reference) {
					host = candidate.ID
					break
				}
			}
		}

		peers[host] = append(peers[host], displayName(summary))
	}

	return peers
}

func (c *Client) inspect(ctx context.Context, id string) (Target, error) {
	result, err := c.api.ContainerInspect(
		ctx,
		id,
		client.ContainerInspectOptions{},
	)
	if err != nil {
		return Target{}, fmt.Errorf(errInspect, ShortID(id), err)
	}

	target, err := targetFrom(result.Container)
	if err != nil {
		return Target{}, fmt.Errorf(errInspect, ShortID(id), err)
	}

	return target, nil
}

func targetFrom(raw container.InspectResponse) (Target, error) {
	if raw.HostConfig == nil {
		return Target{}, ErrNoHostConfig
	}

	target := Target{
		ID:          raw.ID,
		ImageID:     raw.Image,
		Name:        strings.TrimPrefix(raw.Name, namePrefix),
		Running:     raw.State != nil && raw.State.Running,
		Labels:      map[string]string{},
		NetworkMode: string(raw.HostConfig.NetworkMode),
		PidMode:     string(raw.HostConfig.PidMode),
		IpcMode:     string(raw.HostConfig.IpcMode),
		UsernsMode:  string(raw.HostConfig.UsernsMode),
		Privileged:  raw.HostConfig.Privileged,
		SecurityOpt: raw.HostConfig.SecurityOpt,
		Inspected:   true,

		AutoRemove:          raw.HostConfig.AutoRemove,
		FloatingPorts:       floatingPorts(raw),
		DroppedCapabilities: raw.HostConfig.CapDrop,
	}

	target.Capabilities = append(target.Capabilities, raw.HostConfig.CapAdd...)

	for _, device := range raw.HostConfig.Devices {
		target.Devices = append(target.Devices, device.PathOnHost)
	}

	if raw.Config != nil {
		target.Image = raw.Config.Image
		target.User = raw.Config.User
		target.UnlimitedStop = raw.Config.StopTimeout != nil &&
			*raw.Config.StopTimeout < 0
		for key, value := range raw.Config.Labels {
			target.Labels[key] = value
		}
	}

	target.Project = target.Labels[LabelComposeProject]
	target.Service = target.Labels[LabelComposeService]

	if raw.HostConfig != nil {
		for destination := range raw.HostConfig.Tmpfs {
			target.Mounts = append(target.Mounts, Mount{
				Type:        tmpfsType,
				Destination: destination,
				ReadWrite:   true,
			})
		}
	}

	for _, point := range raw.Mounts {
		if point.Source != "" {
			target.BindSources = append(target.BindSources, point.Source)
		}

		target.Mounts = append(target.Mounts, Mount{
			Type:        string(point.Type),
			Source:      point.Source,
			Destination: point.Destination,
			ReadWrite:   point.RW,
			Name:        point.Name,
		})
	}

	return target, nil
}

func floatingPorts(raw container.InspectResponse) []string {
	bound := raw.HostConfig.PortBindings
	floating := []string{}

	for port, bindings := range bound {
		for _, binding := range bindings {
			number, err := strconv.ParseUint(binding.HostPort, 10, 16)
			if err != nil || number == 0 {
				floating = append(floating, port.String())
			}
		}
	}

	if raw.HostConfig.PublishAllPorts && raw.Config != nil {
		for port := range raw.Config.ExposedPorts {
			if len(bound[port]) == 0 {
				floating = append(floating, port.String())
			}
		}
	}

	slices.Sort(floating)

	return slices.Compact(floating)
}

func displayName(summary container.Summary) string {
	if len(summary.Names) > 0 {
		return strings.TrimPrefix(summary.Names[0], namePrefix)
	}
	return ShortID(summary.ID)
}

func joinNames(targets []Target) string {
	names := make([]string, len(targets))
	for i, t := range targets {
		names[i] = t.Name
	}
	return strings.Join(names, ", ")
}
