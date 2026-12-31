/*
©AngelaMos | 2026
replay_test.go

Tests for repeating a recorded run, with and without values from the range

rangeOn() puts a gateway and its identity provider on the fake daemon, which is
all that a dependency outage needs. quickly() measures for 500 ms with a sample
every 10 ms. That still makes the 5 pairs a conclusion needs if each pair takes
ten times as long.

Tests:
  TestAReplayOfARangeRunNeedsNothingButTheRange - also a replay of a replay
  TestAReplayAsksTheOperatorOnlyForACredentialTheyGave - by its variable

Connects to:
  configuration.go - the code under test
  experiment_test.go - runs leavesItsReplayToTheRange() for every experiment
  exit_test.go, recovery_test.go - use quickly()
*/

package cli

import (
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/experiment"
	"github.com/CarterPerez-dev/khaos/internal/rangelab"
	"github.com/CarterPerez-dev/khaos/internal/record"
)

func quickly(args ...string) []string {
	return append(
		args,
		"--"+flagBaselineFor, "500ms", "--"+flagFaultFor, "500ms",
		"--"+flagRecoverFor, "500ms", "--"+flagSampleEvery, "10ms",
	)
}

func unavailable(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusServiceUnavailable)
}

func rangeOn(
	t *testing.T, daemon *dockertest.Daemon, outage http.HandlerFunc,
) string {
	t.Helper()

	gateway := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			provider, up := daemon.Find(rangelab.IDPName)
			switch {
			case r.URL.Path == "/token":
				_, _ = io.WriteString(w, `{"token":"`+rangeIssuedToken+`"}`)
			case !up || provider.State.Paused:
				outage(w, r)
			case r.Header.Get("Authorization") != "Bearer "+rangeIssuedToken:
				w.WriteHeader(http.StatusUnauthorized)
			}
		},
	))
	t.Cleanup(gateway.Close)

	address, err := url.Parse(gateway.URL)
	if err != nil {
		t.Fatal(err)
	}

	inRange := func(c *container.InspectResponse) {
		c.Config.Labels = maps.Clone(c.Config.Labels)
		c.Config.Labels[dockerx.LabelComposeProject] = rangelab.ProjectName
	}
	daemon.Add(
		dockertest.Container(
			dockertest.ContainerID("a"), rangelab.GatewayName, inRange,
			func(c *container.InspectResponse) {
				c.NetworkSettings.Ports = network.PortMap{
					network.MustParsePort("8080/tcp"): {
						{HostPort: address.Port()},
					},
				}
			},
		),
		dockertest.Container(
			dockertest.ContainerID("b"), rangelab.IDPName, inRange,
		),
	)

	return gateway.URL
}

func TestAReplayOfARangeRunNeedsNothingButTheRange(t *testing.T) {
	daemon := &dockertest.Daemon{}
	onDaemon(t, daemon)
	rangeOn(t, daemon, unavailable)

	first, second := t.TempDir(), t.TempDir()
	saved := func(dir string) string {
		return filepath.Join(dir, record.RecordFile)
	}
	for _, args := range [][]string{
		quickly(
			"run", experiment.NameDependencyOutage, "--"+flagRecord, first,
		),
		{"replay", saved(first), "--" + flagRecord, second},
		{"replay", saved(second)},
	} {
		said, err := khaos(t, args...)
		if ExitCode(err) != CodeDeviated {
			t.Fatalf(
				"khaos %v: %v, want the outage to be refused\n%s",
				args, err, said,
			)
		}
	}
	if paused := len(daemon.Calls("/pause")); paused != 3 {
		t.Fatalf("the fault was injected %d times, want once per run", paused)
	}

	recorded, err := os.ReadFile(saved(first))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(recorded), rangeIssuedToken) {
		t.Fatalf("the record holds the range's credential:\n%s", recorded)
	}

	daemon.Drop(rangelab.IDPName)
	daemon.Add(dockertest.Container(
		dockertest.ContainerID("c"), rangelab.IDPName,
	))
	said, err := khaos(t, "replay", saved(first), "--plan")
	if err == nil || !strings.Contains(err.Error(), "container ID changed") {
		t.Fatalf("a different container was accepted: %v\n%s", err, said)
	}
}

func TestAReplayAsksTheOperatorOnlyForACredentialTheyGave(t *testing.T) {
	daemon := &dockertest.Daemon{}
	onDaemon(t, daemon)
	gateway := rangeOn(t, daemon, unavailable)

	dir := t.TempDir()
	if said, err := khaos(t, quickly(
		"run", experiment.NameDependencyOutage,
		"--"+experiment.ParamTarget, rangelab.IDPName,
		"--"+experiment.ParamURL, gateway,
		"--"+experiment.ParamToken, rangeIssuedToken,
		"--"+flagRecord, dir,
	)...); ExitCode(err) != CodeDeviated {
		t.Fatalf("%v\n%s", err, said)
	}

	replay := []string{
		"replay", filepath.Join(dir, record.RecordFile), "--plan",
	}
	_, err := khaos(t, replay...)
	if err == nil || !strings.Contains(
		err.Error(), envFor(experiment.ParamToken),
	) {
		t.Fatalf("err = %v, want the credential khaos did not keep", err)
	}

	t.Setenv(envFor(experiment.ParamToken), rangeIssuedToken)
	if said, err := khaos(t, replay...); err != nil {
		t.Fatalf("%v\n%s", err, said)
	}
}

func leavesItsReplayToTheRange(
	t *testing.T,
	definition experiment.Definition,
	spec experiment.Experiment,
	filled map[string]string,
) {
	t.Helper()

	attachConfiguration(
		&spec, inputs{}, filled, dockerx.Target{}, &dockerx.Client{},
	)
	left, _, err := spec.Configuration.Resolve(
		func(string) (string, bool) { return "", false },
	)
	if err != nil {
		t.Fatalf("%s cannot be replayed: %v", definition.Name, err)
	}
	if given, _ := partitionFillable(definition, left); len(given) > 0 {
		t.Errorf("the replay supplies %v beside the range", given)
	}

	for _, param := range definition.Params {
		_, kept := left[param.Name]
		if _, answered := filled[param.Name]; kept == answered {
			t.Errorf(
				"--%s: answered by the range: %v, kept in the record: %v",
				param.Name, answered, kept,
			)
		}
	}
}
