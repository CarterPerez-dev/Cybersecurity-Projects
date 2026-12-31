/*
©AngelaMos | 2026
envfault_recovery_test.go

Tests for what the revert of an environment fault removes, on a real Docker

They run only with KHAOS_DOCKER_TESTS=1. The records do not name the copy by its
ID, as after a crash. The revert then looks under the name of the original, and
what it finds there can be the original itself.

Tests:
  The original is never removed, and a second revert is no error
  The copy is removed, and the original gets its name back
  A container of somebody else that took the name is an error, and stays

Connects to:
  envfault.go - has Revert and removeReplacement(), the code under test
  recreate.go - has HeldName(), HeldSuffix and Identify()
*/

package inject

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/journal"
)

const (
	fixtureImage = "alpine:3.22"
)

func dockerOrSkip(t *testing.T) *dockerx.Client {
	t.Helper()
	if os.Getenv("KHAOS_DOCKER_TESTS") != "1" {
		t.Skip("set KHAOS_DOCKER_TESTS=1 to run Docker integration tests")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client, err := dockerx.Open(ctx)
	if err != nil {
		t.Skipf("no docker daemon: %v", err)
	}

	return client
}

func seedOriginal(t *testing.T, name string, labels ...string) string {
	t.Helper()

	args := []string{"create", "--name", name}
	for _, label := range labels {
		args = append(args, "--label", label)
	}
	args = append(args, fixtureImage, "sleep", "300")
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		t.Fatalf("could not create the fixture container: %v", err)
	}

	id := strings.TrimSpace(string(out))

	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })

	return id
}

func TestRecoveryRefusesAnUnownedContainerReusingTheOriginalName(t *testing.T) {
	client := dockerOrSkip(t)
	defer client.Close()
	name := "khaos-env-unowned-" + strings.ToLower(journal.NewID())
	id := seedOriginal(t, name)
	held := dockerx.HeldName(name)
	if err := exec.Command("docker", "rename", id, held).Run(); err != nil {
		t.Fatal(err)
	}
	unrelated := seedOriginal(t, name)
	payload, err := journal.EncodePayload(EnvPlan{
		Kind: EnvUnset, Variable: "SECRET", Held: held, OriginalID: id,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err = (envMutator{kind: EnvUnset}).Revert(
		ctx, Env{Docker: client}, journal.Record{Payload: payload},
	)
	if err == nil || !alive(unrelated) || !alive(id) {
		t.Fatalf(
			"unowned container recovery: error=%v original=%v unrelated=%v",
			err, alive(id), alive(unrelated),
		)
	}
}

func alive(name string) bool {
	return exec.Command("docker", "inspect", name).Run() == nil
}

func TestARevertNeverRemovesTheOriginalContainer(t *testing.T) {
	client := dockerOrSkip(t)
	defer func() { _ = client.Close() }()

	for name, tc := range map[string]struct {
		mustSucceed bool
	}{
		"the rename never happened": {mustSucceed: false},
		"the revert already ran":    {mustSucceed: true},
	} {
		t.Run(name, func(t *testing.T) {
			fixtureName := "khaos-envrevert-" + strings.ToLower(journal.NewID())
			originalID := seedOriginal(t, fixtureName)

			payload, err := json.Marshal(EnvPlan{
				Kind:       EnvUnset,
				Variable:   "A_SECRET",
				Held:       fixtureName + dockerx.HeldSuffix,
				OriginalID: originalID,
			})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}

			ctx, cancel := context.WithTimeout(
				context.Background(),
				60*time.Second,
			)
			defer cancel()

			revertErr := (envMutator{kind: EnvUnset}).Revert(
				ctx,
				Env{Docker: client},
				journal.Record{Payload: payload},
			)

			if !alive(fixtureName) {
				t.Fatalf(
					"khaos removed the operator's own container %q (id %s): the revert resolved the replacement by name, and that name was the original's",
					fixtureName,
					dockerx.ShortID(originalID),
				)
			}

			if tc.mustSucceed && revertErr != nil {
				t.Fatalf(
					"replaying a revert that already completed returned %v; it has to be a no-op, or the record stays outstanding and the run reports an unreverted fault",
					revertErr,
				)
			}
		})
	}
}

func TestARevertStillRemovesAGenuineReplacement(t *testing.T) {
	client := dockerOrSkip(t)
	defer func() { _ = client.Close() }()

	fixtureName := "khaos-envrevert-" + strings.ToLower(journal.NewID())
	held := fixtureName + dockerx.HeldSuffix

	originalID := seedOriginal(t, fixtureName)

	if err := exec.Command("docker", "rename", fixtureName, held).
		Run(); err != nil {
		t.Skipf("could not rename the fixture aside: %v", err)
	}

	owner := journal.NewID()
	replacementID := seedOriginal(t, fixtureName, ReplacementLabel+"="+owner)

	if replacementID == originalID {
		t.Fatal("the fixture did not create a second container")
	}

	payload, err := json.Marshal(EnvPlan{
		Kind:       EnvUnset,
		Variable:   "A_SECRET",
		Held:       held,
		OriginalID: originalID,
		Owner:      owner,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if err := (envMutator{kind: EnvUnset}).Revert(
		ctx,
		Env{Docker: client},
		journal.Record{Payload: payload},
	); err != nil {
		t.Fatalf("revert: %v", err)
	}

	if alive(replacementID) {
		t.Errorf(
			"the replacement %s survived the revert, so the guard is refusing to remove anything at all",
			dockerx.ShortID(replacementID),
		)
	}

	id, err := client.Identify(ctx, fixtureName)
	if err != nil {
		t.Fatalf("the original was not restored under its own name: %v", err)
	}

	if id != originalID {
		t.Errorf(
			"%q is %s, want the original %s",
			fixtureName,
			dockerx.ShortID(id),
			dockerx.ShortID(originalID),
		)
	}
}
