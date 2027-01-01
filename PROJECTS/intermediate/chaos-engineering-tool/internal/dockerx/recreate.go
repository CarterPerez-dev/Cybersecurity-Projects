/*
©AngelaMos | 2026
recreate.go

Puts a copy with another environment in the place of a container

The original is stopped, renamed and kept. The copy has its image, its volumes,
and the aliases, pinned address and MAC of every network, because other services
find it by them. Stop() sends no timeout, since that would replace the one that
the container was given. Remove() deletes anonymous volumes too, so it is only
for containers that khaos has made.

Key exports:
  Spec, Capture, Recreate - What a copy needs, and starting one
  Stop, Rename, Start, Remove, Identify - The steps around that
  EnvValue, ShadowedEmpty, WithoutVariable and others - Read or edit variables

Connects to:
  envfault.go - replaces a target, and puts the original back
  registry.go, session.go (run) - stop a target and start it again
  mutator.go, resolver.go - make their containers with create()
  actions.go - has complete() and classify()
*/

package dockerx

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"
)

const (
	HeldSuffix = "-khaos-held"

	HeldVarPrefix = "KHAOS_HELD_"

	envAssign     = "="
	bindSeparator = ":"

	errCapture         = "read %s back before replacing it: %w"
	errNoConfig        = "%w: the daemon returned no configuration for %s, so khaos cannot build a replacement for it"
	errRename          = "rename %s to %s: %w"
	errRecreate        = "create the replacement for %s: %w"
	errStartReplaced   = "start the replacement for %s: %w"
	errStopContainer   = "stop %s before replacing it: %w"
	errStartContainer  = "start %s: %w"
	errRemoveContainer = "remove %s: %w"

	errImageEnv     = "read the environment %s bakes into its own image: %w"
	errNoVariable   = "%w: %s does not carry %s in its environment, so there is nothing for khaos to take away"
	errImageDefines = "%w: %s is defined by the IMAGE %s as well as by the container, so a replacement created without it gets the image's value back and khaos would report a fault the daemon had undone. Shadow it with the empty-value fault instead, or target a service that does not bake it in"
)

var ErrNoContainerConfig = errors.New(
	"the daemon returned no configuration to rebuild from",
)

var ErrVariableAbsent = errors.New(
	"that variable is not in the target's environment",
)

var ErrImageDefinesVariable = errors.New(
	"the image defines that variable, so removing the container's copy changes nothing",
)

type Spec struct {
	Name string

	ImageID    string
	Config     *container.Config
	HostConfig *container.HostConfig
	Networks   map[string]*network.EndpointSettings
}

func (c *Client) Capture(
	ctx context.Context,
	containerID string,
) (Spec, error) {
	result, err := c.api.ContainerInspect(
		ctx,
		containerID,
		client.ContainerInspectOptions{},
	)
	if err != nil {
		return Spec{}, fmt.Errorf(
			errCapture,
			ShortID(containerID),
			c.classify(err),
		)
	}

	raw := result.Container

	if raw.Config == nil || raw.HostConfig == nil {
		return Spec{}, fmt.Errorf(
			errNoConfig,
			ErrNoContainerConfig,
			ShortID(containerID),
		)
	}

	spec := Spec{
		Name:       strings.TrimPrefix(raw.Name, namePrefix),
		ImageID:    raw.Image,
		Config:     raw.Config,
		HostConfig: onItsVolumes(raw.HostConfig, raw.Mounts),
		Networks:   map[string]*network.EndpointSettings{},
	}

	if raw.NetworkSettings == nil {
		return spec, nil
	}

	for name, settings := range raw.NetworkSettings.Networks {
		if settings == nil {
			continue
		}

		copied := settings.Copy()
		copied.EndpointID = ""
		copied.NetworkID = ""
		copied.Gateway = netip.Addr{}
		copied.IPAddress = netip.Addr{}
		copied.IPv6Gateway = netip.Addr{}
		copied.GlobalIPv6Address = netip.Addr{}
		copied.IPPrefixLen = 0
		copied.GlobalIPv6PrefixLen = 0

		copied.DNSNames = nil

		spec.Networks[name] = copied
	}

	return spec, nil
}

func onItsVolumes(
	host *container.HostConfig,
	mounted []container.MountPoint,
) *container.HostConfig {
	out := *host
	out.Binds, out.Mounts = nil, nil
	named := map[string]bool{}

	for _, bind := range host.Binds {
		if source, _, found := strings.Cut(bind, bindSeparator); found {
			named[source] = true
			out.Binds = append(out.Binds, bind)
		}
	}
	for _, each := range host.Mounts {
		if each.Type != mount.TypeVolume || each.Source != "" {
			named[each.Source] = true
			out.Mounts = append(out.Mounts, each)
		}
	}
	for _, each := range mounted {
		if each.Type != mount.TypeVolume || named[each.Name] {
			continue
		}
		out.Mounts = append(out.Mounts, mount.Mount{
			Type:          mount.TypeVolume,
			Source:        each.Name,
			Target:        each.Destination,
			ReadOnly:      !each.RW,
			VolumeOptions: &mount.VolumeOptions{NoCopy: true},
		})
	}

	return &out
}

func (c *Client) Identify(ctx context.Context, ref string) (string, error) {
	result, err := c.api.ContainerInspect(
		ctx,
		ref,
		client.ContainerInspectOptions{},
	)
	if err != nil {
		return "", c.classify(err)
	}

	return result.Container.ID, nil
}

func (c *Client) Rename(ctx context.Context, containerID, name string) error {
	if err := complete(ctx, changePatience, func(ctx context.Context) error {
		_, err := c.api.ContainerRename(
			ctx,
			containerID,
			client.ContainerRenameOptions{NewName: name},
		)
		return err
	}); err != nil {
		return fmt.Errorf(
			errRename,
			ShortID(containerID),
			name,
			c.classify(err),
		)
	}

	return nil
}

func (c *Client) Recreate(
	ctx context.Context,
	spec Spec,
	environ []string,
) (string, error) {
	config := *spec.Config
	config.Env = environ
	config.Image = spec.ImageID

	id, err := c.create(ctx, client.ContainerCreateOptions{
		Name:       spec.Name,
		Config:     &config,
		HostConfig: spec.HostConfig,
		NetworkingConfig: &network.NetworkingConfig{
			EndpointsConfig: spec.Networks,
		},
	})
	if err != nil {
		return id, fmt.Errorf(errRecreate, spec.Name, c.classify(err))
	}

	if _, err := c.api.ContainerStart(
		ctx,
		id,
		client.ContainerStartOptions{},
	); err != nil {
		return id, fmt.Errorf(errStartReplaced, spec.Name, c.classify(err))
	}

	return id, nil
}

func (c *Client) create(
	ctx context.Context,
	options client.ContainerCreateOptions,
) (string, error) {
	var created client.ContainerCreateResult

	err := complete(ctx, changePatience, func(ctx context.Context) error {
		var err error
		created, err = c.api.ContainerCreate(ctx, options)
		return err
	})

	return created.ID, err
}

func (c *Client) ImageEnv(ctx context.Context, image string) ([]string, error) {
	result, err := c.api.ImageInspect(ctx, image)
	if err != nil {
		return nil, fmt.Errorf(errImageEnv, image, c.classify(err))
	}

	if result.Config == nil {
		return nil, nil
	}

	return result.Config.Env, nil
}

func EnvValue(environ []string, name string) (string, bool) {
	value := ""
	found := false

	for _, pair := range environ {
		key, rest, ok := strings.Cut(pair, envAssign)
		if !ok || key != name {
			continue
		}

		value = rest
		found = true
	}

	return value, found
}

func WithoutVariable(environ []string, name string) []string {
	out := make([]string, 0, len(environ))

	for _, pair := range environ {
		if key, _, ok := strings.Cut(pair, envAssign); ok && key == name {
			continue
		}

		out = append(out, pair)
	}

	return out
}

func ShadowedEmpty(environ []string, name string) []string {
	return append(slices.Clone(environ), name+envAssign)
}

func HeldFor(name string) string {
	return HeldVarPrefix + name
}

func ImageDefines(imageEnv []string, name string) bool {
	_, found := EnvValue(imageEnv, name)

	return found
}

func HeldName(name string) string {
	return name + HeldSuffix
}

func Variables(environ []string) []string {
	seen := map[string]bool{}

	for _, pair := range environ {
		if key, _, ok := strings.Cut(pair, envAssign); ok {
			seen[key] = true
		}
	}

	return slices.Sorted(maps.Keys(seen))
}

func (c *Client) Stop(ctx context.Context, containerID string) error {
	grace, err := c.stopGrace(ctx, containerID)
	if err == nil {
		err = complete(ctx, grace+killPatience, func(
			ctx context.Context,
		) error {
			_, err := c.api.ContainerStop(
				ctx,
				containerID,
				client.ContainerStopOptions{},
			)
			return err
		})
	}
	if err != nil {
		return fmt.Errorf(
			errStopContainer,
			ShortID(containerID),
			c.classify(err),
		)
	}

	return nil
}

const (
	daemonStopGrace = 10 * time.Second

	killPatience = 20 * time.Second
)

func (c *Client) stopGrace(
	ctx context.Context,
	containerID string,
) (time.Duration, error) {
	result, err := c.api.ContainerInspect(
		ctx,
		containerID,
		client.ContainerInspectOptions{},
	)
	if err != nil {
		return 0, err
	}

	config := result.Container.Config
	if config == nil || config.StopTimeout == nil || *config.StopTimeout < 0 {
		return daemonStopGrace, nil
	}

	return time.Duration(*config.StopTimeout) * time.Second, nil
}

func (c *Client) Start(ctx context.Context, containerID string) error {
	if _, err := c.api.ContainerStart(
		ctx,
		containerID,
		client.ContainerStartOptions{},
	); err != nil {
		return fmt.Errorf(
			errStartContainer,
			ShortID(containerID),
			c.classify(err),
		)
	}

	return nil
}

func (c *Client) Remove(ctx context.Context, containerID string) error {
	_, err := c.api.ContainerRemove(
		ctx,
		containerID,
		client.ContainerRemoveOptions{Force: true, RemoveVolumes: true},
	)
	if err == nil {
		return nil
	}

	classified := c.classify(err)
	if errors.Is(classified, ErrContainerGone) {
		return nil
	}

	return fmt.Errorf(errRemoveContainer, ShortID(containerID), classified)
}
