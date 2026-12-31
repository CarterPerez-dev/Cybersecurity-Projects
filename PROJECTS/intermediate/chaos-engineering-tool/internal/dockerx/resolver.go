/*
©AngelaMos | 2026
resolver.go

Runs khaos's DNS resolver in a container, from an image made of khaos itself

The image has one file, the khaos binary, and is tagged with a hash of it, so a
new build never starts an old resolver. The nonce that arms a fault goes into
the environment and never onto the command line, which every user of the host
can read. Docker takes a fixed address only on a network with a configured
subnet, so khaos lets it choose and asks afterwards.

Key exports:
  RunResolver, FindResolver, DiscardResolver and others - Start, find and remove
  ImportResolverImage, SelfStatic - Make the image, or see if khaos can be one
  RequireEmbeddedDNS - Refuses a network on which Docker answers no names

Connects to:
  resolvercmd.go - starts, lists and removes a resolver
  dnsfault.go, experiment.go (cli) - find the one that serves a network
  mutator.go - runs its helpers from the same image
  control.go (dnsrv) - has the port that ResolverControlURL() names
*/

package dockerx

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	"github.com/moby/moby/client"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
)

const (
	ResolverLabel        = "khaos.resolver"
	ResolverNetworkLabel = "khaos.resolver.network"
	ResolverNonceLabel   = "khaos.resolver.nonce"
	ResolverValue        = "true"

	ResolverImagePrefix = "khaos-dnsrv"

	ResolverEntrypoint = "/khaos"
	ResolverCommand    = "serve-resolver"

	EnvResolverNonce = "KHAOS_RESOLVER_NONCE"

	resolverBinaryMode = 0o555

	digestLength = 12
	selfExe      = "/proc/self/exe"
)

const (
	errReadSelf       = "read khaos's own binary at %s: %w"
	errDynamicSelf    = "%w: %s"
	errTarSelf        = "build the resolver image layer: %w"
	errImportImage    = "import the resolver image %s: %w"
	errImportDrain    = "import the resolver image %s: the daemon reported: %s"
	errCreateResolve  = "create the chaos resolver container on %s: %w"
	errStartResolve   = "start the chaos resolver container %s: %w"
	errResolverAddr   = "read the chaos resolver's address on %s: %w"
	errListResolvers  = "list khaos's resolver containers: %w"
	errResolverExists = "%w: %s already serves DNS for %s"
	errNoEmbeddedDNS  = "%w: %s. khaos's resolver hands every name outside its zone to the one Docker runs on a user-defined network, so here the target would lose them all. Put the target on a network made with `docker network create` and serve that one"

	dynamicSelfFix = "khaos imports its OWN binary as a one-layer container image with no base, and two tiers need that: `khaos resolver up`, because an unprivileged process cannot bind port 53 and Docker's --dns carries an address with no port, and the `credential.secret_file_` faults, because read-only is a property of the target's mount rather than of the volume and only a helper mounting it read-write can reach a `:ro` secret. A base-less image carries no shared libraries, so the binary has to be statically linked and this one is not. Rebuild with CGO_ENABLED=0 (the justfile and the release builds both do), or install the released binary. Running `dns.` experiments against a resolver that already exists, including the range's, does not need this, and no other family needs it at all"

	filterLabelKey = "label"
)

var ErrDynamicSelf = errors.New(
	"this khaos binary is dynamically linked and cannot be its own container image",
)

var ErrResolverNotFound = errors.New("no chaos resolver exists on that network")

var ErrResolverExists = errors.New(
	"a khaos resolver is already serving that network",
)

var ErrNoEmbeddedDNS = errors.New(
	"Docker answers no names for the containers on that network",
)

type Resolver struct {
	ID      string
	Name    string
	Network string
	Address string
	Nonce   string
	Running bool
}

type ResolverSpec struct {
	Network string

	Name string

	Nonce string

	Zone map[string]string

	Control string
}

func SelfStatic() error {
	return staticELF(selfExe)
}

func staticELF(path string) error {
	file, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf(errReadSelf, path, err)
	}
	defer func() { _ = file.Close() }()

	for _, prog := range file.Progs {
		if prog.Type == elf.PT_INTERP {
			return fmt.Errorf(errDynamicSelf, ErrDynamicSelf, dynamicSelfFix)
		}
	}

	return nil
}

func (c *Client) ImportResolverImage(ctx context.Context) (string, error) {
	if err := SelfStatic(); err != nil {
		return "", err
	}

	binary, err := os.ReadFile(selfExe)
	if err != nil {
		return "", fmt.Errorf(errReadSelf, selfExe, err)
	}

	digest := sha256.Sum256(binary)
	tag := ResolverImagePrefix + ":" +
		hex.EncodeToString(digest[:])[:digestLength]

	if have, err := c.hasImage(ctx, tag); err == nil && have {
		return tag, nil
	}

	layer, err := tarSingleFile(ResolverEntrypoint, binary)
	if err != nil {
		return "", fmt.Errorf(errTarSelf, err)
	}

	result, err := c.api.ImageImport(
		ctx,
		client.ImageImportSource{
			Source:     bytes.NewReader(layer),
			SourceName: "-",
		},
		tag,
		client.ImageImportOptions{
			Changes: []string{
				`ENTRYPOINT ["` + ResolverEntrypoint + `"]`,
			},
		},
	)
	if err != nil {
		return "", fmt.Errorf(errImportImage, tag, err)
	}
	defer func() { _ = result.Close() }()

	body, err := io.ReadAll(result)
	if err != nil {
		return "", fmt.Errorf(errImportImage, tag, err)
	}

	if strings.Contains(string(body), `"error"`) {
		return "", fmt.Errorf(errImportDrain, tag, firstLine(body))
	}

	c.pruneResolverImages(ctx, tag)

	return tag, nil
}

func (c *Client) pruneResolverImages(ctx context.Context, keep string) {
	result, err := c.api.ImageList(ctx, client.ImageListOptions{})
	if err != nil {
		return
	}

	for _, image := range result.Items {
		for _, tag := range image.RepoTags {
			if tag == keep ||
				!strings.HasPrefix(tag, ResolverImagePrefix+":") {
				continue
			}

			_, _ = c.api.ImageRemove(ctx, tag, client.ImageRemoveOptions{})
		}
	}
}

func (c *Client) hasImage(ctx context.Context, tag string) (bool, error) {
	result, err := c.api.ImageList(ctx, client.ImageListOptions{})
	if err != nil {
		return false, err
	}

	for _, image := range result.Items {
		if slices.Contains(image.RepoTags, tag) {
			return true, nil
		}
	}

	return false, nil
}

func RequireEmbeddedDNS(networkName string) error {
	if container.NetworkMode(networkName).IsUserDefined() {
		return nil
	}

	return fmt.Errorf(errNoEmbeddedDNS, ErrNoEmbeddedDNS, networkName)
}

func (c *Client) RunResolver(
	ctx context.Context,
	spec ResolverSpec,
) (Resolver, error) {
	if err := RequireEmbeddedDNS(spec.Network); err != nil {
		return Resolver{}, err
	}

	if existing, err := c.FindResolver(ctx, spec.Network); err == nil {
		return Resolver{}, fmt.Errorf(
			errResolverExists,
			ErrResolverExists,
			existing.Name,
			spec.Network,
		)
	} else if !errors.Is(err, ErrResolverNotFound) {
		return Resolver{}, err
	}

	image, err := c.ImportResolverImage(ctx)
	if err != nil {
		return Resolver{}, err
	}

	id, err := c.create(ctx, client.ContainerCreateOptions{
		Name: spec.Name,
		Config: &container.Config{
			Image: image,
			Cmd:   resolverArgs(spec),
			Env:   resolverEnv(spec),
			Labels: map[string]string{
				ResolverLabel:        ResolverValue,
				ResolverNetworkLabel: spec.Network,
				ResolverNonceLabel:   spec.Nonce,
			},
		},
		HostConfig: &container.HostConfig{
			RestartPolicy: container.RestartPolicy{
				Name: container.RestartPolicyDisabled,
			},
		},
		NetworkingConfig: &network.NetworkingConfig{
			EndpointsConfig: map[string]*network.EndpointSettings{
				spec.Network: {},
			},
		},
	})
	if err != nil {
		cause := fmt.Errorf(errCreateResolve, spec.Network, err)
		if id != "" {
			return Resolver{}, c.DiscardResolver(ctx, id, cause)
		}
		return Resolver{}, cause
	}

	if _, err := c.api.ContainerStart(
		ctx,
		id,
		client.ContainerStartOptions{},
	); err != nil {
		return Resolver{}, c.DiscardResolver(ctx, id,
			fmt.Errorf(errStartResolve, ShortID(id), err))
	}

	address, err := c.NetworkAddress(ctx, id, spec.Network)
	if err != nil {
		return Resolver{}, c.DiscardResolver(ctx, id,
			fmt.Errorf(errResolverAddr, spec.Network, err))
	}

	return Resolver{
		ID:      id,
		Name:    spec.Name,
		Network: spec.Network,
		Address: address,
		Nonce:   spec.Nonce,
		Running: true,
	}, nil
}

func (c *Client) DiscardResolver(
	ctx context.Context,
	id string,
	cause error,
) error {
	cleanup, cancel := context.WithTimeout(
		context.WithoutCancel(ctx), 30*time.Second,
	)
	defer cancel()
	return errors.Join(cause, c.RemoveResolver(cleanup, id))
}

func (c *Client) FindResolver(
	ctx context.Context,
	networkName string,
) (Resolver, error) {
	resolvers, err := c.Resolvers(ctx)
	if err != nil {
		return Resolver{}, err
	}

	for _, resolver := range resolvers {
		if resolver.Network == networkName {
			return resolver, nil
		}
	}

	return Resolver{}, fmt.Errorf("%w: %s", ErrResolverNotFound, networkName)
}

func (c *Client) Resolvers(ctx context.Context) ([]Resolver, error) {
	result, err := c.api.ContainerList(ctx, client.ContainerListOptions{
		All: true,
		Filters: make(client.Filters).Add(
			filterLabelKey,
			ResolverLabel+"="+ResolverValue,
		),
	})
	if err != nil {
		return nil, fmt.Errorf(errListResolvers, err)
	}

	out := make([]Resolver, 0, len(result.Items))

	for _, summary := range result.Items {
		networkName := summary.Labels[ResolverNetworkLabel]

		resolver := Resolver{
			ID:      summary.ID,
			Name:    containerName(summary.Names),
			Network: networkName,
			Nonce:   summary.Labels[ResolverNonceLabel],
			Running: started(summary.State),
		}

		if address, err := c.NetworkAddress(
			ctx,
			summary.ID,
			networkName,
		); err == nil {
			resolver.Address = address
		}

		out = append(out, resolver)
	}

	return out, nil
}

func (c *Client) RemoveResolver(ctx context.Context, containerID string) error {
	_, err := c.api.ContainerRemove(
		ctx,
		containerID,
		client.ContainerRemoveOptions{
			Force: true,
		},
	)

	if err != nil && errors.Is(c.classify(err), ErrContainerGone) {
		return nil
	}

	return err
}

func resolverArgs(spec ResolverSpec) []string {
	args := []string{
		ResolverCommand,
		"--control", spec.Control,
	}

	for _, name := range sortedKeys(spec.Zone) {
		args = append(args, "--zone", name+"="+spec.Zone[name])
	}

	return args
}

func resolverEnv(spec ResolverSpec) []string {
	return []string{EnvResolverNonce + "=" + spec.Nonce}
}

func sortedKeys(values map[string]string) []string {
	out := make([]string, 0, len(values))
	for key := range values {
		out = append(out, key)
	}
	slices.Sort(out)
	return out
}

func containerName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return strings.TrimPrefix(names[0], "/")
}

func firstLine(payload []byte) string {
	text := strings.TrimSpace(string(payload))
	if index := strings.IndexByte(text, '\n'); index > 0 {
		return text[:index]
	}
	return text
}

func tarSingleFile(name string, content []byte) ([]byte, error) {
	var buffer bytes.Buffer

	writer := tar.NewWriter(&buffer)

	if err := writer.WriteHeader(&tar.Header{
		Name: strings.TrimPrefix(name, "/"),
		Mode: resolverBinaryMode,
		Size: int64(len(content)),
	}); err != nil {
		return nil, err
	}

	if _, err := writer.Write(content); err != nil {
		return nil, err
	}

	if err := writer.Close(); err != nil {
		return nil, err
	}

	return buffer.Bytes(), nil
}

func ResolverControlName(networkName string) string {
	return "control." + networkName + ".khaos.invalid."
}

func ResolverControlURL(address string) string {
	return fmt.Sprintf("http://%s:%d", address, dnsrv.ControlPort)
}
