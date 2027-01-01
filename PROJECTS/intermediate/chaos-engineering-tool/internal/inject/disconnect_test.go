/*
©AngelaMos | 2026
disconnect_test.go

Tests for reconnecting a container to its network, with a stand-in for Docker

Tests:
  A container may come back on another address, and khaos reports both
  A second revert of the same record is no error
  One that stopped meanwhile is attached again, and starts on its old address

Connects to:
  registry.go - has disconnectMutator, the code under test
  daemon.go - stands in for Docker, and gives out the lowest free address
  credaddress_test.go, dns_recovery_test.go - use connected() and apiID too
  secretfault_test.go, leftbehind_test.go - use apiName too
*/

package inject

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const (
	apiName     = "shop-api"
	migrateName = "shop-migrate"
)

var (
	apiID     = dockertest.ContainerID("a")
	migrateID = dockertest.ContainerID("b")
)

func connected(t *testing.T, daemon *dockertest.Daemon) *dockerx.Client {
	t.Helper()

	client, err := dockerx.Connect(
		t.Context(), dockerx.Endpoint{Host: daemon.Serve(t)},
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	return client
}

func pinnedTo(address string) func(*container.InspectResponse) {
	return func(c *container.InspectResponse) {
		c.NetworkSettings.Networks[dockertest.Network].IPAMConfig = &network.EndpointIPAMConfig{
			IPv4Address: netip.MustParseAddr(address),
		}
	}
}

func addressOf(t *testing.T, daemon *dockertest.Daemon) string {
	t.Helper()

	found, ok := daemon.Find(apiName)
	if !ok {
		t.Fatalf("%s is gone", apiName)
	}
	endpoint := found.NetworkSettings.Networks[dockertest.Network]
	if endpoint == nil {
		t.Fatalf("%s is detached", apiName)
	}

	return endpoint.IPAddress.String()
}

func disconnected(
	t *testing.T,
	env Env,
) journal.Record {
	t.Helper()

	mutator := disconnectMutator{}
	target := dockerx.Target{ID: apiID, Name: apiName}

	payload, err := mutator.Plan(t.Context(), env, target)
	if err != nil {
		t.Fatal(err)
	}
	if err := mutator.Apply(t.Context(), env, target, payload); err != nil {
		t.Fatal(err)
	}

	return journal.Record{
		TargetID: apiID, TargetName: apiName, Payload: payload,
	}
}

func TestAReconnectMayComeBackOnAnotherDynamicAddress(t *testing.T) {
	daemon := &dockertest.Daemon{}
	daemon.Add(
		dockertest.Container(migrateID, migrateName),
		dockertest.Container(apiID, apiName),
	)
	daemon.Drop(migrateName)
	before := addressOf(t, daemon)

	notes := []string{}
	env := Env{
		Docker: connected(t, daemon),
		Note:   func(note string) { notes = append(notes, note) },
	}
	record := disconnected(t, env)

	for _, attempt := range []string{"the revert", "a later reclaim"} {
		if err := (disconnectMutator{}).Revert(
			t.Context(), env, record,
		); err != nil {
			t.Fatalf(
				"%s failed although the endpoint is back on an address the daemon chose, as it was before: %v",
				attempt,
				err,
			)
		}
	}

	after := addressOf(t, daemon)
	if after == before {
		t.Fatal("the daemon gave the old address back, so nothing was tested")
	}
	for _, want := range []string{before, after} {
		if said := strings.Join(notes, "\n"); !strings.Contains(said, want) {
			t.Errorf(
				"the target moved from %s to %s and khaos reported only %q",
				before, after, said,
			)
		}
	}
}

func TestATargetThatExitedWhileDisconnectedIsAttachedAgain(t *testing.T) {
	for name, edit := range map[string]func(*container.InspectResponse){
		"on a dynamic address": func(*container.InspectResponse) {},
		"on a pinned address":  pinnedTo("172.22.0.40"),
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &dockertest.Daemon{}
			daemon.Add(dockertest.Container(apiID, apiName, edit))
			env := Env{Docker: connected(t, daemon)}
			before := addressOf(t, daemon)
			record := disconnected(t, env)

			if err := env.Docker.Stop(t.Context(), apiID); err != nil {
				t.Fatal(err)
			}
			if err := (disconnectMutator{}).Revert(
				t.Context(), env, record,
			); err != nil {
				t.Fatalf(
					"a stopped container has no address to compare, and the record can never settle: %v",
					err,
				)
			}

			if err := env.Docker.Start(t.Context(), apiID); err != nil {
				t.Fatal(err)
			}
			if after := addressOf(t, daemon); after != before {
				t.Fatalf("it came back on %s, want %s", after, before)
			}
		})
	}
}
