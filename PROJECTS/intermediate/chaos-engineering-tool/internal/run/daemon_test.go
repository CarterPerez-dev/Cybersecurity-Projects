/*
©AngelaMos | 2026
daemon_test.go

Tests for real faults on a stand-in for Docker

To interrupt a fault, a test cancels the context once the stand-in has the
request. The stand-in finishes the change all the same, as Docker does.

Tests:
  An interrupted change is undone after Docker has finished it
  A container that RefuseStop() turns down is not stopped, and nothing is owed
  The copy for an environment fault runs the image and volumes of the original
  A fault settles if its original is gone, and only khaos's copy is removed

Connects to:
  session.go, injector.go, reclaim.go - the code under test
  envfault.go, recreate.go, refuse_fault.go - are tested here as well
  daemon.go - stands in for Docker
*/

package run

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"

	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const (
	apiName        = "shop-api"
	secretVariable = "SECRET"
	restartKind    = "restart"
	requestTakes   = 400 * time.Millisecond
)

var (
	apiID   = dockertest.ContainerID("a")
	apiPort = network.MustParsePort("8080/tcp")

	envUnset = inject.EnvFaultKind(inject.EnvUnset)
	envEmpty = inject.EnvFaultKind(inject.EnvEmpty)
)

func apiContainer(
	edits ...func(*container.InspectResponse),
) *container.InspectResponse {
	return dockertest.Container(apiID, apiName, append(
		[]func(*container.InspectResponse){func(c *container.InspectResponse) {
			c.Config.Env = []string{secretVariable + "=x"}
			published(c, "41234")
		}},
		edits...,
	)...)
}

func published(c *container.InspectResponse, hostPort string) {
	c.HostConfig.PortBindings = network.PortMap{
		apiPort: []network.PortBinding{{HostPort: hostPort}},
	}
}

func attach(t *testing.T, daemon *dockertest.Daemon) *dockerx.Client {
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

type disruption struct {
	session *Session
	log     *journal.Journal
	apply   func(context.Context) error
}

func disrupt(
	t *testing.T,
	daemon *dockertest.Daemon,
	kind string,
) disruption {
	t.Helper()

	client := attach(t, daemon)
	env := inject.Env{Docker: client}

	switch kind {
	case envUnset:
		env.EnvPlan = &inject.EnvPlan{
			Kind: inject.EnvUnset, Variable: secretVariable,
		}
	case envEmpty:
		env.EnvPlan = &inject.EnvPlan{
			Kind: inject.EnvEmpty, Variable: secretVariable,
		}
	}

	log := tempJournal(t)
	session := NewSession(env, log, time.Minute)

	return disruption{
		session: session, log: log,
		apply: func(ctx context.Context) error {
			if kind != restartKind {
				injector := &Injector{Session: session, Resolver: client}
				return injector.Inject(ctx, kind, apiName)
			}

			accepted, err := client.Accept(
				ctx, apiName, dockerx.Filter{}, dockerx.Guard{},
			)
			if err != nil {
				return err
			}
			return session.Restart(ctx, accepted)
		},
	}
}

func outstandingIn(t *testing.T, log *journal.Journal) []journal.Record {
	t.Helper()

	live, err := journal.Outstanding(log.Path())
	if err != nil {
		t.Fatal(err)
	}

	return live
}

func TestAnInterruptedRequestIsUndoneOnceTheDaemonHasFinishedIt(
	t *testing.T,
) {
	for name, each := range map[string]struct {
		kind    string
		request string
	}{
		"pausing":                {inject.KindPause, "pause"},
		"disconnecting":          {inject.KindDisconnect, "disconnect"},
		"stopping for a fault":   {envUnset, "stop"},
		"renaming aside":         {envUnset, "rename"},
		"creating the stand-in":  {envUnset, "create"},
		"stopping for a restart": {restartKind, "stop"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, interrupt := context.WithCancel(t.Context())
			defer interrupt()

			daemon := &dockertest.Daemon{Before: func(change string) {
				if change == each.request {
					interrupt()
					time.Sleep(requestTakes)
				}
			}}
			daemon.Add(apiContainer())
			fault := disrupt(t, daemon, each.kind)

			if err := fault.apply(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("an interrupted fault reported %v", err)
			}
			if err := fault.session.RevertFaults(
				context.WithoutCancel(ctx), nil,
			); err != nil {
				t.Fatalf("the rollback failed: %v", err)
			}
			daemon.Settle()

			after, found := daemon.Find(apiName)
			if !found || after.ID != apiID {
				t.Fatalf(
					"%q is no longer the target (found %v)", apiName, found,
				)
			}
			if !after.State.Running || after.State.Paused ||
				after.NetworkSettings.Networks[dockertest.Network] == nil {
				t.Fatalf(
					"the daemon finished the abandoned request after the rollback: running=%v paused=%v networks=%v, with %d record(s) outstanding",
					after.State.Running,
					after.State.Paused,
					after.NetworkSettings.Networks,
					len(outstandingIn(t, fault.log)),
				)
			}
			if live := outstandingIn(t, fault.log); len(live) != 0 {
				t.Fatalf("a restored target is still owed %v", live)
			}
		})
	}
}

func TestATargetThatCannotSurviveAStopIsRefusedBeforeIt(t *testing.T) {
	forever := -1

	for name, edit := range map[string]func(*container.InspectResponse){
		"deleted by the daemon when it stops": func(
			c *container.InspectResponse,
		) {
			c.HostConfig.AutoRemove = true
		},
		"host port left to the daemon": func(c *container.InspectResponse) {
			published(c, "")
		},
		"host port zero": func(c *container.InspectResponse) {
			published(c, "0")
		},
		"host port picked from a range": func(c *container.InspectResponse) {
			published(c, "41000-41010")
		},
		"every exposed port published": func(c *container.InspectResponse) {
			c.HostConfig.PortBindings = nil
			c.HostConfig.PublishAllPorts = true
			c.Config.ExposedPorts = network.PortSet{apiPort: {}}
		},
		"no limit on how long a stop takes": func(
			c *container.InspectResponse,
		) {
			c.Config.StopTimeout = &forever
		},
	} {
		for _, kind := range []string{envUnset, envEmpty, restartKind} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				daemon := &dockertest.Daemon{}
				daemon.Add(apiContainer(edit))
				fault := disrupt(t, daemon, kind)

				err := fault.apply(t.Context())

				if stops := daemon.Calls("/stop"); len(stops) != 0 {
					t.Fatalf("khaos stopped it anyway: %v (%v)", stops, err)
				}
				var refusal *dockerx.Refusal
				if !errors.As(err, &refusal) || refusal.Fix == "" {
					t.Fatalf("no refusal with a fix: %v", err)
				}
				if live := outstandingIn(t, fault.log); len(live) != 0 {
					t.Fatalf("a refused fault left %v outstanding", live)
				}
			})
		}
	}
}

func TestATargetOnAFixedPortIsStoppedAndRestored(t *testing.T) {
	for _, kind := range []string{envUnset, envEmpty, restartKind} {
		t.Run(kind, func(t *testing.T) {
			daemon := &dockertest.Daemon{}
			daemon.Add(apiContainer())
			fault := disrupt(t, daemon, kind)

			if err := fault.apply(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(daemon.Calls("/stop")) == 0 {
				t.Fatal("nothing was stopped, so the refusals prove nothing")
			}
			if err := fault.session.RevertAll(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			if after, _ := daemon.Find(apiName); after.ID != apiID ||
				!after.State.Running {
				t.Fatalf("the target did not come back: %+v", after)
			}
		})
	}
}

func TestTheReplacementRunsTheImageTheTargetIsRunning(t *testing.T) {
	daemon := &dockertest.Daemon{}
	original := apiContainer()
	daemon.Add(original)
	fault := disrupt(t, daemon, envUnset)

	if err := fault.apply(t.Context()); err != nil {
		t.Fatal(err)
	}

	replacement, found := daemon.Find(apiName)
	if !found || replacement.ID == apiID {
		t.Fatal("the target was not replaced")
	}
	if replacement.Config.Image != original.Image {
		t.Errorf(
			"the replacement was created from %q, which can be a newer build than the running %q",
			replacement.Config.Image,
			original.Image,
		)
	}
	if inspected := daemon.Calls(
		"/images/" + original.Config.Image,
	); len(inspected) != 0 {
		t.Errorf(
			"whether the image defines the variable was read off the tag: %v",
			inspected,
		)
	}
}

type storage struct {
	source   string
	readOnly bool

	untouched bool
}

func mounted(
	t *testing.T,
	c container.InspectResponse,
) map[string]storage {
	t.Helper()

	out := map[string]storage{}
	put := func(path string, each storage) {
		if _, taken := out[path]; taken {
			t.Fatalf("Duplicate mount point: %s", path)
		}
		out[path] = each
	}

	for _, bind := range c.HostConfig.Binds {
		fields := strings.Split(bind, ":")
		if len(fields) == 1 {
			put(bind, storage{})
			continue
		}
		put(fields[1], storage{
			source: fields[0], readOnly: slices.Contains(fields[2:], "ro"),
		})
	}
	for _, each := range c.HostConfig.Mounts {
		put(each.Target, storage{
			source: each.Source, readOnly: each.ReadOnly,
			untouched: each.VolumeOptions != nil && each.VolumeOptions.NoCopy,
		})
	}
	for path := range c.Config.Volumes {
		if _, taken := out[path]; !taken {
			put(path, storage{})
		}
	}

	return out
}

func TestTheReplacementRunsOnTheVolumesOfTheOriginal(t *testing.T) {
	daemon := &dockertest.Daemon{}
	daemon.Add(apiContainer(func(c *container.InspectResponse) {
		c.Config.Volumes = map[string]struct{}{"/data": {}}
		c.HostConfig.Binds = []string{
			"/cache", "orders:/orders", "/etc/shop:/etc/shop:ro",
		}
		c.HostConfig.Mounts = []mount.Mount{
			{Type: mount.TypeVolume, Target: "/spool", ReadOnly: true},
			{Type: mount.TypeVolume, Source: "keys", Target: "/keys"},
		}
		for path, name := range map[string]string{
			"/data": "0a1b", "/cache": "2c3d", "/spool": "4e5f",
			"/orders": "orders", "/keys": "keys",
		} {
			c.Mounts = append(c.Mounts, container.MountPoint{
				Type: mount.TypeVolume, Name: name, Destination: path,
				RW: path != "/spool",
			})
		}
		c.Mounts = append(c.Mounts, container.MountPoint{
			Type: mount.TypeBind, Source: "/etc/shop",
			Destination: "/etc/shop",
		})
	}))
	fault := disrupt(t, daemon, envUnset)
	if err := fault.apply(t.Context()); err != nil {
		t.Fatal(err)
	}

	replacement, _ := daemon.Find(apiName)
	want := map[string]storage{
		"/data":     {source: "0a1b", untouched: true},
		"/cache":    {source: "2c3d", untouched: true},
		"/spool":    {source: "4e5f", untouched: true, readOnly: true},
		"/orders":   {source: "orders"},
		"/keys":     {source: "keys"},
		"/etc/shop": {source: "/etc/shop", readOnly: true},
	}
	if got := mounted(t, replacement); !maps.Equal(got, want) {
		t.Errorf("mounts: %+v\nwant: %+v", got, want)
	}

	if err := fault.session.RevertAll(t.Context(), nil); err != nil {
		t.Fatal(err)
	}
	if removed := daemon.Calls("DELETE "); len(removed) != 1 ||
		!strings.Contains(removed[0], "v=1") {
		t.Errorf("a volume made for the replacement stays behind: %v", removed)
	}
}

func TestAnEnvironmentFaultSettlesOnceItsOriginalIsGone(t *testing.T) {
	const owner = "this-mutation"
	stranger := dockertest.ContainerID("b")

	for name, each := range map[string]struct {
		successor *container.InspectResponse
		survives  bool
	}{
		"nothing took the name": {},
		"the service was recreated by its owner": {
			successor: dockertest.Container(stranger, apiName),
			survives:  true,
		},
		"the stand-in is still running": {
			successor: dockertest.Container(
				stranger, apiName, func(c *container.InspectResponse) {
					c.Config.Labels[inject.ReplacementLabel] = owner
				},
			),
		},
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &dockertest.Daemon{}
			if each.successor != nil {
				daemon.Add(each.successor)
			}
			client := attach(t, daemon)
			log := tempJournal(t)

			payload, err := journal.EncodePayload(inject.EnvPlan{
				Kind: inject.EnvUnset, Variable: secretVariable,
				Held: dockerx.HeldName(apiName), OriginalID: apiID,
				Owner: owner,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := log.Append(journal.Record{
				MutationID: journal.NewID(), Kind: envUnset,
				Daemon: dockertest.ID, TargetID: apiID,
				TargetName: apiName, Payload: payload,
				Phase: journal.PhaseApplied,
			}); err != nil {
				t.Fatal(err)
			}

			sweep := Reclaim(
				t.Context(), inject.Env{Docker: client}, log,
				time.Now().UTC(), false,
			)

			if live := outstandingIn(t, log); len(live) != 0 {
				t.Fatalf(
					"there is no original left to restore and the record blocks every later run: %v",
					sweep.Results[0].Err,
				)
			}
			if daemon.Running(apiName) != each.survives {
				t.Fatalf(
					"the container holding the name survived=%v, want %v",
					daemon.Running(apiName), each.survives,
				)
			}
			if detail := sweep.Results[0].Record.Detail; detail == "" {
				t.Fatal(
					"the record settled without saying the target is gone",
				)
			}
		})
	}
}
