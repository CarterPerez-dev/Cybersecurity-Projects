/*
©AngelaMos | 2026
complete_test.go

Tests for changes that go on at Docker after khaos was told to stop

Tests:
  A change is not even started if the context is cancelled already
  A daemon that never answers holds khaos for changePatience and no longer
  A container that Docker made after the cancellation is still named
  The time that a stop may take is the one of the container, or Docker's default

Connects to:
  actions.go - has complete(), the code under test
  recreate.go - has create() and stopGrace(), which are tested here too
  daemon.go - stands in for Docker
  refuse_test.go - has acceptableID
*/

package dockerx

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/CarterPerez-dev/khaos/internal/dockertest"
)

func TestAChangeNobodyAsksForAnyMoreIsNotStarted(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	err := complete(ctx, time.Minute, func(context.Context) error {
		t.Error("the change was started after the cancellation")
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want the cancellation", err)
	}
}

func TestAChangeTheDaemonNeverAnswersIsGivenUpAfterItsPatience(
	t *testing.T,
) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var cancelled time.Time
		err := complete(ctx, changePatience, func(ctx context.Context) error {
			cancelled = time.Now()
			cancel()
			<-ctx.Done()
			return ctx.Err()
		})

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want the cancellation", err)
		}
		if held := time.Since(cancelled); held != changePatience {
			t.Fatalf(
				"a daemon that never answers held khaos for %s, want %s",
				held,
				changePatience,
			)
		}
	})
}

func TestACreateNobodyWaitsForAnyMoreStillNamesItsContainer(t *testing.T) {
	const made = "the-container-the-daemon-made"

	ctx, giveUp := context.WithCancel(t.Context())
	defer giveUp()

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("API-Version", "1.56")
			w.Header().Set("Content-Type", "application/json")
			if strings.HasSuffix(r.URL.Path, "/containers/create") {
				giveUp()
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"Id":"`+made+`"}`)
			}
		},
	))
	t.Cleanup(server.Close)
	khaos, err := Connect(t.Context(), Endpoint{Host: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = khaos.Close() })

	id, err := khaos.create(ctx, client.ContainerCreateOptions{
		Config: &container.Config{Image: "khaos-dnsrv:test"},
	})
	if id != made || !errors.Is(err, context.Canceled) {
		t.Fatalf(
			"the daemon made %q, and the caller who has to remove it is told %q (%v)",
			made,
			id,
			err,
		)
	}
}

func TestAStopIsGivenTheGraceTheContainerWasGiven(t *testing.T) {
	for name, each := range map[string]struct {
		timeout *int
		want    time.Duration
	}{
		"none configured": {nil, daemonStopGrace},
		"killed at once":  {new(0), 0},
		"configured":      {new(45), 45 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &dockertest.Daemon{}
			daemon.Add(dockertest.Container(
				acceptableID, "shop-api",
				func(c *container.InspectResponse) {
					c.Config.StopTimeout = each.timeout
				},
			))
			client, err := Connect(
				t.Context(), Endpoint{Host: daemon.Serve(t)},
			)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = client.Close() })

			grace, err := client.stopGrace(t.Context(), acceptableID)
			if err != nil {
				t.Fatal(err)
			}
			if grace != each.want {
				t.Fatalf("grace = %s, want %s", grace, each.want)
			}
		})
	}
}
