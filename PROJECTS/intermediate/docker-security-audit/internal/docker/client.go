/*
© AngelaMos | 2026
client.go

Docker API client wrapper with singleton initialization and per-call
timeouts

Wraps the official Docker SDK client using sync.Once so all analyzers
share one connection. Every API method creates a child context with
an operation-specific timeout from config/constants.go. Provides
ping, info, container list/inspect, and image list/inspect/history.

Docker returns the mounts of a container, and images or containers of
the same age, in random order. They are sorted here, so that two scans
of an unchanged host give the same report.

Key exports:
  Client - wraps the client.Client of the SDK with timeout-aware methods
  NewClient - singleton constructor reading DOCKER_HOST from environment

Connects to:
  config/constants.go - reads ConnectionTimeout, InspectTimeout,
DefaultTimeout
  analyzer/container.go - ListContainers, InspectContainer
  analyzer/daemon.go - Info
  analyzer/image.go - ListImages, InspectImage, ImageHistory
  scanner.go - constructs Client and passes it to runtime analyzers
*/

package docker

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/image"
	"github.com/moby/moby/api/types/system"
	"github.com/moby/moby/client"

	"github.com/CarterPerez-dev/docksec/internal/config"
)

type Client struct {
	api *client.Client
}

var (
	instance *Client
	once     sync.Once
	initErr  error
)

func NewClient() (*Client, error) {
	once.Do(func() {
		cli, err := client.New(client.FromEnv)
		if err != nil {
			initErr = fmt.Errorf("creating docker client: %w", err)
			return
		}
		instance = &Client{api: cli}
	})

	if initErr != nil {
		return nil, initErr
	}
	return instance, nil
}

func (c *Client) Close() error {
	if c.api != nil {
		return c.api.Close()
	}
	return nil
}

func (c *Client) Ping(ctx context.Context) error {
	pingCtx, cancel := context.WithTimeout(ctx, config.ConnectionTimeout)
	defer cancel()

	_, err := c.api.Ping(pingCtx, client.PingOptions{})
	if err != nil {
		return fmt.Errorf("pinging docker daemon: %w", err)
	}
	return nil
}

func (c *Client) Info(ctx context.Context) (system.Info, error) {
	infoCtx, cancel := context.WithTimeout(ctx, config.DefaultTimeout)
	defer cancel()

	result, err := c.api.Info(infoCtx, client.InfoOptions{})
	if err != nil {
		return system.Info{}, fmt.Errorf("getting docker info: %w", err)
	}
	return result.Info, nil
}

func (c *Client) ListContainers(
	ctx context.Context,
	all bool,
) ([]container.Summary, error) {
	listCtx, cancel := context.WithTimeout(ctx, config.DefaultTimeout)
	defer cancel()

	result, err := c.api.ContainerList(
		listCtx,
		client.ContainerListOptions{All: all},
	)
	if err != nil {
		return nil, fmt.Errorf("listing containers: %w", err)
	}

	slices.SortFunc(result.Items, func(a, b container.Summary) int {
		return newestFirst(a.Created, b.Created, a.ID, b.ID)
	})
	return result.Items, nil
}

func (c *Client) InspectContainer(
	ctx context.Context,
	containerID string,
) (container.InspectResponse, error) {
	inspectCtx, cancel := context.WithTimeout(ctx, config.InspectTimeout)
	defer cancel()

	result, err := c.api.ContainerInspect(
		inspectCtx,
		containerID,
		client.ContainerInspectOptions{},
	)
	if err != nil {
		return container.InspectResponse{}, fmt.Errorf(
			"inspecting container %s: %w",
			containerID,
			err,
		)
	}

	mounts := result.Container.Mounts
	slices.SortFunc(mounts, func(a, b container.MountPoint) int {
		return cmp.Compare(a.Destination, b.Destination)
	})
	return result.Container, nil
}

func (c *Client) ListImages(ctx context.Context) ([]image.Summary, error) {
	listCtx, cancel := context.WithTimeout(ctx, config.DefaultTimeout)
	defer cancel()

	result, err := c.api.ImageList(listCtx, client.ImageListOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing images: %w", err)
	}

	slices.SortFunc(result.Items, func(a, b image.Summary) int {
		return newestFirst(a.Created, b.Created, a.ID, b.ID)
	})
	return result.Items, nil
}

func newestFirst(createdA, createdB int64, idA, idB string) int {
	return cmp.Or(cmp.Compare(createdB, createdA), cmp.Compare(idA, idB))
}

func (c *Client) InspectImage(
	ctx context.Context,
	imageID string,
) (image.InspectResponse, error) {
	inspectCtx, cancel := context.WithTimeout(ctx, config.InspectTimeout)
	defer cancel()

	result, err := c.api.ImageInspect(inspectCtx, imageID)
	if err != nil {
		return image.InspectResponse{}, fmt.Errorf(
			"inspecting image %s: %w",
			imageID,
			err,
		)
	}
	return result.InspectResponse, nil
}

func (c *Client) ImageHistory(
	ctx context.Context,
	imageID string,
) ([]image.HistoryResponseItem, error) {
	historyCtx, cancel := context.WithTimeout(ctx, config.InspectTimeout)
	defer cancel()

	result, err := c.api.ImageHistory(historyCtx, imageID)
	if err != nil {
		return nil, fmt.Errorf("getting image history %s: %w", imageID, err)
	}
	return result.Items, nil
}
