/*
©AngelaMos | 2026
client_test.go

Tests: Client against a fake Docker daemon

Tests:
  TestClient_ListsNewestFirstThenByID - containers and images
  TestClient_MountsAreInOrder - sorted by their path in the container

Connects to:
  client.go - Client under test
  dockertest - the daemon that answers
*/

package docker

import (
	"os"
	"testing"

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
