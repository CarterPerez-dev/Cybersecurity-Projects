/*
©AngelaMos | 2026
client_test.go

Tests: Client against a fake Docker daemon

Tests:
  TestClient_ListsNewestFirstThenByID - containers and images
  TestClient_ListContainers - stopped ones only for a caller that wants all
  TestClient_NotFound - no container has the ID of an image, and the error
still says what is wrong
  TestClient_MountsAreInOrder - sorted by their path in the container

Connects to:
  client.go - Client under test
  dockertest - the daemon that answers
*/

package docker

import (
	"os"
	"testing"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/image"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/docksec/internal/docker/dockertest"
)

const (
	monday  = "2026-12-07T08:00:00Z"
	tuesday = "2026-12-08T08:00:00Z"
)

var daemon dockertest.Daemon

func TestMain(m *testing.M) {
	os.Exit(daemon.RunTests(m))
}

func newClient(t *testing.T) *Client {
	t.Helper()
	daemon.Reset()

	client, err := NewClient()
	require.NoError(t, err)
	return client
}

func TestClient_ListsNewestFirstThenByID(t *testing.T) {
	client := newClient(t)
	for id, created := range map[string]string{
		"c": monday, "a": monday, "d": tuesday, "b": monday,
	} {
		daemon.AddContainer(
			container.InspectResponse{ID: id, Created: created},
		)
		daemon.AddImage(image.InspectResponse{ID: id, Created: created})
	}

	containers, err := client.ListContainers(t.Context(), true)
	require.NoError(t, err)
	images, err := client.ListImages(t.Context())
	require.NoError(t, err)

	var containerIDs, imageIDs []string
	for _, ctr := range containers {
		containerIDs = append(containerIDs, ctr.ID)
	}
	for _, img := range images {
		imageIDs = append(imageIDs, img.ID)
	}
	want := []string{"d", "a", "b", "c"}
	assert.Equal(t, want, containerIDs)
	assert.Equal(t, want, imageIDs)
}

func TestClient_ListContainers(t *testing.T) {
	client := newClient(t)
	for id, state := range map[string]*container.State{
		"created": nil,
		"exited":  {Status: container.StateExited},
		"paused":  {Status: container.StatePaused, Running: true},
		"running": {Status: container.StateRunning, Running: true},
	} {
		daemon.AddContainer(container.InspectResponse{ID: id, State: state})
	}

	for wantsAll, want := range map[bool][]string{
		true:  {"created", "exited", "paused", "running"},
		false: {"paused", "running"},
	} {
		containers, err := client.ListContainers(t.Context(), wantsAll)
		require.NoError(t, err)

		var ids []string
		for _, ctr := range containers {
			ids = append(ids, ctr.ID)
		}
		assert.Equal(t, want, ids, "all: %t", wantsAll)
	}
}

func TestClient_NotFound(t *testing.T) {
	client := newClient(t)
	daemon.AddContainer(container.InspectResponse{ID: "container"})
	daemon.AddImage(image.InspectResponse{ID: "image"})

	_, ofContainer := client.InspectContainer(t.Context(), "image")
	_, ofImage := client.InspectImage(t.Context(), "container")
	_, ofHistory := client.ImageHistory(t.Context(), "container")
	for _, err := range []error{ofContainer, ofImage, ofHistory} {
		assert.True(t, errdefs.IsNotFound(err), "%v", err)
	}
}

func TestClient_MountsAreInOrder(t *testing.T) {
	client := newClient(t)
	daemon.AddContainer(container.InspectResponse{
		ID: "web",
		Mounts: []container.MountPoint{
			{Source: "/a", Destination: "/var/log"},
			{Source: "/b", Destination: "/etc"},
			{Source: "/c", Destination: "/srv"},
		},
	})

	info, err := client.InspectContainer(t.Context(), "web")
	require.NoError(t, err)

	var destinations []string
	for _, mount := range info.Mounts {
		destinations = append(destinations, mount.Destination)
	}
	assert.Equal(t, []string{"/etc", "/srv", "/var/log"}, destinations)
}
