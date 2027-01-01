// ©AngelaMos | 2026
// recovery_test.go

package cli

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"

	"github.com/CarterPerez-dev/khaos/internal/dbx"
	"github.com/CarterPerez-dev/khaos/internal/dockertest"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/experiment"
	"github.com/CarterPerez-dev/khaos/internal/inject"
	"github.com/CarterPerez-dev/khaos/internal/journal"
	"github.com/CarterPerez-dev/khaos/internal/probe"
	"github.com/CarterPerez-dev/khaos/internal/record"
	"github.com/CarterPerez-dev/khaos/internal/run"
	"github.com/CarterPerez-dev/khaos/internal/secretfile"
	"github.com/CarterPerez-dev/khaos/internal/statedir"
)

const (
	shopAPI     = "shop-api"
	shopDB      = "shop-db"
	briefly     = "20ms"
	otherDaemon = "daemon-on-another-machine"
	heldSecret  = "/run/secrets/db_password"
)

func onDaemon(t *testing.T, daemon *dockertest.Daemon) *journal.Journal {
	t.Helper()

	t.Setenv(dockerx.EnvDockerHost, daemon.Serve(t))
	t.Setenv(statedir.EnvStateDir, t.TempDir())

	paths, err := statedir.Default()
	if err != nil {
		t.Fatal(err)
	}
	log, err := journal.Open(paths.Journal())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })

	return log
}

func khaos(t *testing.T, args ...string) (string, error) {
	t.Helper()

	var out bytes.Buffer
	root := NewRoot()
	root.SetArgs(args)
	root.SetOut(&out)
	root.SetErr(&out)
	err := root.ExecuteContext(t.Context())

	return out.String(), err
}

func owed(
	t *testing.T,
	log *journal.Journal,
	kind, daemon string,
	plan any,
) journal.Record {
	t.Helper()

	payload, err := journal.EncodePayload(plan)
	if err != nil {
		t.Fatal(err)
	}
	record := journal.Record{
		MutationID: journal.NewID(), Kind: kind, Daemon: daemon,
		TargetID: dockertest.ContainerID("f"), TargetName: shopDB,
		Payload: payload, Phase: journal.PhaseApplied,
		ExpiresAt: time.Now().UTC().Add(-time.Minute),
	}
	if err := log.Append(record); err != nil {
		t.Fatal(err)
	}

	return record
}

// abandoned leaves a fault on shopAPI the way a khaos does that is killed.
func abandoned(
	t *testing.T,
	log *journal.Journal,
	kind string,
	env inject.Env,
) journal.Record {
	t.Helper()

	docker, err := dockerx.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = docker.Close() }()
	env.Docker = docker

	if err := (&run.Injector{
		Session:  run.NewSession(env, log, time.Minute),
		Resolver: docker,
	}).Inject(t.Context(), kind, shopAPI); err != nil {
		t.Fatal(err)
	}
	live, err := journal.Outstanding(log.Path())
	if err != nil || len(live) != 1 {
		t.Fatalf("outstanding: %v (%v), want one fault", live, err)
	}

	return live[0]
}

func TestARevertSaysWhatItCouldNotPutBackExactly(t *testing.T) {
	const freed, given = "172.22.0.2", "172.22.0.3"

	for name, disconnectAndRevert := range map[string]func(
		*testing.T, *journal.Journal,
	) (string, error){
		"the run that injected the fault": func(
			t *testing.T, _ *journal.Journal,
		) (string, error) {
			return khaos(
				t, "inject", inject.KindDisconnect, shopAPI, "--hold", briefly,
			)
		},
		"a later reclaim": func(
			t *testing.T, log *journal.Journal,
		) (string, error) {
			abandoned(t, log, inject.KindDisconnect, inject.Env{})

			return khaos(t, "reclaim")
		},
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &dockertest.Daemon{}
			daemon.Add(
				dockertest.Container(dockertest.ContainerID("b"), shopDB),
				dockertest.Container(dockertest.ContainerID("a"), shopAPI),
			)
			log := onDaemon(t, daemon)
			daemon.Drop(shopDB)

			said, err := disconnectAndRevert(t, log)
			if err != nil {
				t.Fatalf("%v\n%s", err, said)
			}
			for _, want := range []string{freed, given} {
				if !strings.Contains(said, want) {
					t.Fatalf(
						"the target moved from %s to %s and the operator is not told:\n%s",
						given,
						freed,
						said,
					)
				}
			}
		})
	}
}

func TestAFaultNothingIsLeftToUndoCanBeForgotten(t *testing.T) {
	for name, each := range map[string]struct {
		kind string
		plan any
		left []string
	}{
		"a password in a database that was recreated": {
			kind: inject.CredKind(dbx.Rotate),
			plan: map[string]any{
				"trap": dbx.Trap{Kind: dbx.Rotate, Role: "shop_app"},
				"plan": inject.CredPlan{
					Engine: dbx.Postgres, Address: "172.22.0.9:5432",
					Admin: inject.CredSource{
						ContainerID: dockertest.ContainerID("f"),
						Role:        "postgres",
						PasswordVar: "POSTGRES_PASSWORD",
					},
				},
			},
			left: []string{"shop_app", "172.22.0.9:5432"},
		},
		"a secret on a volume": {
			kind: inject.SecretKind(secretfile.Missing),
			plan: inject.SecretPlan{
				Mount: dockerx.Mount{
					Type: "volume", Name: "shop-secrets",
					Destination: "/run/secrets",
				},
				Mutation: secretfile.Mutation{
					Kind: secretfile.Missing, Path: heldSecret,
					Aside: secretfile.AsideFor(heldSecret),
				},
			},
			left: []string{secretfile.AsideFor(heldSecret), "shop-secrets"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &dockertest.Daemon{}
			daemon.Add(dockertest.Container(
				dockertest.ContainerID("a"), shopAPI,
			))
			log := onDaemon(t, daemon)
			record := owed(t, log, each.kind, dockertest.ID, each.plan)

			said, err := khaos(t, "reclaim")
			if !errors.Is(err, run.ErrRevertFailed) ||
				!strings.Contains(said, record.MutationID) {
				t.Fatalf(
					"the failed reclaim has to name %s: %v\n%s",
					record.MutationID, err, said,
				)
			}

			pause := []string{
				"inject", inject.KindPause, shopAPI, "--hold", briefly,
			}
			_, err = khaos(t, pause...)
			if !errors.Is(err, run.ErrRevertFailed) || !strings.Contains(
				err.Error(), "khaos reclaim --forget "+record.MutationID,
			) {
				t.Fatalf("the refusal does not say how to get past it: %v", err)
			}

			said, err = khaos(t, "reclaim", "--forget", record.MutationID)
			if err != nil {
				t.Fatalf("forgetting it failed: %v\n%s", err, said)
			}
			for _, want := range append(each.left, record.MutationID, shopDB) {
				if !strings.Contains(said, want) {
					t.Errorf(
						"what is left behind has to name %q:\n%s", want, said,
					)
				}
			}

			if said, err := khaos(t, pause...); err != nil {
				t.Fatalf("khaos still refuses to work: %v\n%s", err, said)
			}
		})
	}
}

// The journal line that held the name of the original goes in the same call, so
// this is the last moment anybody can read it.
func TestForgettingAFaultSaysWhatStateTheTargetMayBeIn(t *testing.T) {
	const variable = "SECRET"

	for name, each := range map[string]struct {
		kind string
		env  inject.Env
		left []string
	}{
		"its environment": {
			kind: inject.EnvFaultKind(inject.EnvUnset),
			env: inject.Env{EnvPlan: &inject.EnvPlan{
				Kind: inject.EnvUnset, Variable: variable,
			}},
			left: []string{dockerx.HeldName(shopAPI), variable},
		},
		"its networks": {
			kind: inject.KindDisconnect, left: []string{dockertest.Network},
		},
		"its processes": {
			kind: inject.KindPause, left: []string{"paused"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			daemon := &dockertest.Daemon{}
			daemon.Add(dockertest.Container(
				dockertest.ContainerID("a"), shopAPI,
				func(c *container.InspectResponse) {
					c.Config.Env = []string{variable + "=x"}
				},
			))
			record := abandoned(t, onDaemon(t, daemon), each.kind, each.env)

			said, err := khaos(t, "reclaim", "--forget", record.MutationID)
			if err != nil {
				t.Fatalf("%v\n%s", err, said)
			}
			for _, want := range each.left {
				if !strings.Contains(said, want) {
					t.Errorf("no word about %q:\n%s", want, said)
				}
			}
		})
	}
}

func TestOnlyAnOutstandingFaultCanBeForgotten(t *testing.T) {
	daemon := &dockertest.Daemon{}
	daemon.Add(dockertest.Container(dockertest.ContainerID("a"), shopAPI))
	log := onDaemon(t, daemon)
	record := abandoned(t, log, inject.KindPause, inject.Env{})

	for name, id := range map[string]string{
		"mistyped": "no-such-mutation", "empty": "",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := khaos(t, "reclaim", "--forget", id)
			if !errors.Is(err, run.ErrNotOutstanding) ||
				!strings.Contains(err.Error(), record.MutationID) {
				t.Errorf("err = %v, want what can be forgotten", err)
			}

			live, err := journal.Outstanding(log.Path())
			if err != nil || len(live) != 1 {
				t.Errorf("outstanding: %v (%v), want one fault", live, err)
			}
			if thawed := daemon.Calls("/unpause"); len(thawed) != 0 {
				t.Errorf("khaos reclaimed what nobody asked for: %v", thawed)
			}
		})
	}
}

// khaos cannot tell what a line cut off by a power loss was about, so it stops
// injecting until the operator has been told, and no longer than that.
func TestReclaimIsTheWayOutOfADamagedJournal(t *testing.T) {
	const torn = `{"mutation_id":"m1","phase":"app`

	daemon := &dockertest.Daemon{}
	daemon.Add(dockertest.Container(dockertest.ContainerID("a"), shopAPI))
	log := onDaemon(t, daemon)
	aside := log.Path() + ".damaged"
	if err := os.WriteFile(log.Path(), []byte(torn), 0o600); err != nil {
		t.Fatal(err)
	}

	pause := []string{"inject", inject.KindPause, shopAPI, "--hold", briefly}
	_, err := khaos(t, pause...)
	if !errors.Is(err, run.ErrRevertFailed) ||
		!errors.Is(err, journal.ErrDamaged) ||
		!strings.Contains(err.Error(), "`khaos reclaim`") {
		t.Fatalf("err = %v, want a refusal that says what to do", err)
	}

	// The line stays while a fault is outstanding, and for a reclaim that runs
	// beside another khaos.
	record := owed(t, log, inject.KindPause, otherDaemon, struct{}{})
	for _, args := range [][]string{
		{"reclaim"},
		{"reclaim", "--" + flagForget, record.MutationID},
		{"reclaim", "--" + flagExpiredOnly},
	} {
		_, _ = khaos(t, args...)
		if _, err := os.Stat(aside); err == nil {
			t.Fatalf("khaos %v set the line aside", args)
		}
	}

	said, err := khaos(t, "reclaim")
	if !errors.Is(err, journal.ErrDamaged) || ExitCode(err) != CodeUsage ||
		!strings.Contains(said, aside) {
		t.Fatalf("err = %v, want it to name %s:\n%s", err, aside, said)
	}
	if kept, err := os.ReadFile(aside); err != nil ||
		string(kept) != torn+"\n" {
		t.Fatalf("%s holds %q (%v)", aside, kept, err)
	}

	if said, err := khaos(t, "reclaim"); err != nil {
		t.Fatalf("khaos says it again: %v\n%s", err, said)
	}
	if said, err := khaos(t, pause...); err != nil {
		t.Fatalf("khaos still refuses to work: %v\n%s", err, said)
	}
}

// A fault whose lease has run out is reverted before the command does anything
// of its own, and that changes the operator's system like any other revert.
func TestEveryCommandSaysWhatItRevertedOnTheWayIn(t *testing.T) {
	abandon := func(t *testing.T, left ...*container.InspectResponse) {
		t.Helper()

		// Without a docker binary the range commands fail after the sweep.
		t.Setenv("PATH", t.TempDir())
		t.Setenv("XDG_CACHE_HOME", t.TempDir())

		daemon := &dockertest.Daemon{}
		daemon.Add(append(
			left, dockertest.Container(dockertest.ContainerID("a"), shopAPI),
		)...)
		owed(
			t, onDaemon(t, daemon), inject.KindPause, dockertest.ID,
			struct{}{},
		)
	}
	reverted := subject(inject.KindPause, shopDB)

	for name, args := range map[string][]string{
		"reclaim":    {"reclaim"},
		"run":        {"run", experiment.NameDependencyOutage},
		"inject":     {"inject", inject.KindPause, shopAPI, "--hold", briefly},
		"range up":   {"range", "up"},
		"range down": {"range", "down"},
	} {
		t.Run(name, func(t *testing.T) {
			abandon(t, dockertest.Container(
				dockertest.ContainerID("f"), shopDB,
				func(c *container.InspectResponse) { c.State.Paused = true },
			))
			said, _ := khaos(t, args...)
			if !strings.Contains(said, reverted) ||
				strings.Contains(said, msgNothing) {
				t.Errorf("khaos reverted %s and said:\n%s", reverted, said)
			}

			said, err := khaos(t, "reclaim")
			if err != nil || !strings.Contains(said, msgNothing) {
				t.Errorf("there is nothing left to do: %v\n%s", err, said)
			}
		})
		t.Run(name+" after the container went away", func(t *testing.T) {
			abandon(t)
			said, _ := khaos(t, args...)
			if !strings.Contains(said, "no longer exists") {
				t.Errorf("khaos does not say what it found:\n%s", said)
			}
		})
	}
}

// Whatever else reverts the fault ends the run. The bypass it had already seen
// may have come after that, so it is not reported as one.
func TestARunWhoseFaultSomethingElseRevertedIsVoid(t *testing.T) {
	const window = time.Minute

	daemon := &dockertest.Daemon{}
	log := onDaemon(t, daemon)

	docker, err := dockerx.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = docker.Close() }()

	// khaos waits for every answer, so it knows of the first stranger who got in
	// when it sends the second.
	var strangers atomic.Int32
	taken := make(chan run.Sweep, 1)
	rangeOn(t, daemon, func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+rangeIssuedToken &&
			strangers.Add(1) == 2 {
			taken <- run.Reclaim(
				t.Context(), inject.Env{Docker: docker}, log,
				time.Now().UTC().Add(time.Hour), true,
			)
		}
	})

	dir := t.TempDir()
	said, err := khaos(t, append(
		quickly("run", experiment.NameDependencyOutage),
		"--"+flagFaultFor, window.String(), "--"+flagTTL, "2s",
		"--"+flagRecord, dir,
	)...)
	if ExitCode(err) != CodeVoid || !errors.Is(err, run.ErrFaultsTakenAway) {
		t.Fatalf("exit %d, %v, want a void run\n%s", ExitCode(err), err, said)
	}
	if sweep := <-taken; sweep.Succeeded() != 1 {
		t.Fatalf("the fault was not taken away: %+v", sweep)
	}

	rec, err := record.Read(filepath.Join(dir, record.RecordFile))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Windows["fault"].Streams["invalid"].
		Distribution[string(probe.Accepted)] == 0 {
		t.Fatal("khaos saw no bypass, so this is not the case under test")
	}
	measured := time.Duration(rec.Fault.HeldFor) * time.Millisecond
	if measured >= window {
		t.Errorf("khaos went on for %s without its fault", measured)
	}
	if rec.Verdict.Epistemic != string(experiment.Aborted) ||
		rec.Verdict.Direction != string(experiment.Undetermined) ||
		rec.Verdict.Defect || rec.Exit.Code != CodeVoid ||
		rec.Exit.Outcome != string(OutcomeVoid) {
		t.Fatalf(
			"verdict %+v, exit %+v, want a void run",
			rec.Verdict,
			rec.Exit,
		)
	}
	if reasons := strings.Join(
		rec.Verdict.Reasons, "\n",
	); strings.Contains(reasons, "the defect for this control") ||
		!strings.Contains(reasons, run.ErrFaultsTakenAway.Error()) {
		t.Fatalf("the reasons of a void run are:\n%s", reasons)
	}
}

func TestAFaultOnAnotherDaemonIsReportedWithoutBlockingThisOne(
	t *testing.T,
) {
	daemon := &dockertest.Daemon{}
	daemon.Add(dockertest.Container(dockertest.ContainerID("a"), shopAPI))
	log := onDaemon(t, daemon)
	owed(t, log, inject.KindPause, otherDaemon, struct{}{})

	said, err := khaos(
		t, "inject", inject.KindPause, shopAPI, "--hold", briefly,
	)
	if err != nil {
		t.Fatalf(
			"a fault on another daemon blocked this one: %v\n%s", err, said,
		)
	}
	if len(daemon.Calls("/pause")) == 0 {
		t.Fatalf("nothing was injected:\n%s", said)
	}
	for _, want := range []string{
		inject.KindPause, shopDB, journal.ShortDaemon(otherDaemon),
	} {
		if !strings.Contains(said, want) {
			t.Errorf("the warning does not name %q:\n%s", want, said)
		}
	}

	said, err = khaos(t, "reclaim")
	if !errors.Is(err, run.ErrRevertFailed) ||
		!strings.Contains(said, journal.ShortDaemon(otherDaemon)) {
		t.Fatalf(
			"reclaim has to go on reporting it as unfinished: %v\n%s",
			err,
			said,
		)
	}
}
