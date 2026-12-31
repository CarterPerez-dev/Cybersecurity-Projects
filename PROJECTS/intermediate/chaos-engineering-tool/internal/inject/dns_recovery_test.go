/*
©AngelaMos | 2026
dns_recovery_test.go

Tests for disarming the resolver after a crash

Tests:
  A resolver that is gone or stopped has lost the fault, so the revert succeeds
  One that runs without an address is an error, and so is a daemon that fails

Connects to:
  dnsfault.go - has reconnectResolver(), the code under test
  resolver.go (dockerx) - finds the resolver by its labels
  daemon.go - stands in for Docker
  disconnect_test.go - has connected() and apiID
*/

package inject

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"

	"github.com/CarterPerez-dev/khaos/internal/dnsrv"
	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

func TestDNSRecoveryAsksWhetherTheResolverIsStillRunning(t *testing.T) {
	for name, each := range map[string]struct {
		edit    func(*container.InspectResponse)
		settles bool
	}{
		"the fault died with the resolver's memory": {
			edit: func(c *container.InspectResponse) {
				c.State = &container.State{Status: container.StateExited}
			},
			settles: true,
		},
		"a running resolver nobody can address": {
			edit: func(c *container.InspectResponse) {
				c.NetworkSettings.Networks = nil
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &dockertest.Daemon{}
			daemon.Add(dockertest.Container(
				apiID, "khaos-resolver-app",
				func(c *container.InspectResponse) {
					c.Config.Labels = map[string]string{
						dockerx.ResolverLabel:        dockerx.ResolverValue,
						dockerx.ResolverNetworkLabel: dockertest.Network,
						dockerx.ResolverNonceLabel:   "nonce",
					}
				},
				each.edit,
			))
			payload, err := journal.EncodePayload(
				dnsPayload{Network: dockertest.Network},
			)
			if err != nil {
				t.Fatal(err)
			}

			err = (dnsMutator{kind: dnsrv.NXDomain}).Revert(
				t.Context(), Env{Docker: connected(t, daemon)},
				journal.Record{Payload: payload},
			)
			if (err == nil) != each.settles {
				t.Fatalf("settled = %v, want %v (%v)",
					err == nil, each.settles, err)
			}
			if err != nil && !errors.Is(err, ErrResolverUnreachable) {
				t.Fatalf("khaos dialled an address nobody gave it: %v", err)
			}
		})
	}
}

func TestDNSRecoveryDistinguishesAbsenceFromDiscoveryFailure(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(fmt.Sprint(failed), func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("API-Version", "1.56")
				w.Header().Set("Content-Type", "application/json")
				switch {
				case strings.HasSuffix(r.URL.Path, "/containers/json"):
					if failed {
						w.WriteHeader(http.StatusInternalServerError)
						fmt.Fprint(w, `{"message":"daemon unavailable"}`)
					} else {
						fmt.Fprint(w, `[]`)
					}
				case strings.HasSuffix(r.URL.Path, "/info"):
					fmt.Fprint(w, `{"ID":"test-daemon"}`)
				}
			}
			server := httptest.NewServer(http.HandlerFunc(handler))
			defer server.Close()
			docker, err := dockerx.Connect(
				context.Background(), dockerx.Endpoint{Host: server.URL},
			)
			if err != nil {
				t.Fatal(err)
			}
			defer docker.Close()
			payload, err := journal.EncodePayload(
				dnsPayload{Network: "fixture"},
			)
			if err != nil {
				t.Fatal(err)
			}
			err = (dnsMutator{kind: dnsrv.NXDomain}).Revert(
				context.Background(), Env{Docker: docker},
				journal.Record{Payload: payload},
			)
			if (err != nil) != failed {
				t.Fatalf("discovery failure=%v, recovery error=%v", failed, err)
			}
		})
	}
}
