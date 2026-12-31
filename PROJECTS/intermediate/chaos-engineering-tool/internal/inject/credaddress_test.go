/*
©AngelaMos | 2026
credaddress_test.go

Tests that a revert after a crash calls the database at its current address

Two listeners on loopback have the same port. One has the address from the
journal, the other the one that the container has now, and each reports a call.
Neither is a database, so the revert itself always fails.

Tests:
  A database that came back on another address is called there
  A stopped one is not called, because its old address may belong to somebody

Connects to:
  credfault.go, credlifecycle.go - the code under test
  disconnect_test.go - has connected(), pinnedTo() and apiID
  daemon.go - stands in for Docker
*/

package inject

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"

	"github.com/CarterPerez-dev/khaos/internal/dbx"
	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const engineAddress = "127.77.77.77"

func answering(
	t *testing.T,
	address, name string,
	reached chan<- string,
) string {
	t.Helper()

	listener, err := net.Listen("tcp", address)
	if err != nil {
		t.Skipf("no second loopback address here: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			reached <- name
			_ = conn.Close()
		}
	}()

	return listener.Addr().String()
}

func TestAColdCredentialRevertDialsWhereTheEngineIsNow(t *testing.T) {
	const journaled, current = "the journaled address", "the current one"

	for name, each := range map[string]struct {
		state container.ContainerState
		want  string
	}{
		"the engine came back on another address": {
			state: container.StateRunning, want: current,
		},
		"the engine is down and its address is anybody's": {
			state: container.StateExited,
		},
	} {
		t.Run(name, func(t *testing.T) {
			reached := make(chan string, 8)
			before := answering(t, "127.0.0.1:0", journaled, reached)
			_, port, err := net.SplitHostPort(before)
			if err != nil {
				t.Fatal(err)
			}
			answering(
				t, net.JoinHostPort(engineAddress, port), current, reached,
			)

			daemon := &dockertest.Daemon{}
			daemon.Add(dockertest.Container(
				apiID, "db", pinnedTo(engineAddress),
				func(c *container.InspectResponse) {
					c.Config.Env = []string{"POSTGRES_PASSWORD=pw"}
					c.State = &container.State{
						Status:  each.state,
						Running: each.state == container.StateRunning,
					}
				},
			))

			payload, err := journal.EncodePayload(credPayload{
				Trap: dbx.Trap{
					Kind: dbx.Rotate, Role: "khaos_role", Minted: true,
				},
				Plan: CredPlan{
					Engine: dbx.Postgres, Address: before,
					Database: "postgres",
					Admin: CredSource{
						ContainerID: apiID, Role: "postgres",
						PasswordVar: "POSTGRES_PASSWORD",
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			if err := (credentialTier{}).Revert(
				ctx, Env{Docker: connected(t, daemon)},
				journal.Record{Payload: payload},
			); err == nil {
				t.Fatal("no engine answered and the revert says it worked")
			}

			dialled := ""
			select {
			case dialled = <-reached:
			default:
			}
			if dialled != each.want {
				t.Fatalf("khaos dialled %q, want %q", dialled, each.want)
			}
		})
	}
}
