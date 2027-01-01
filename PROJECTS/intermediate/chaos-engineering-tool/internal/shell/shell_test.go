/*
©AngelaMos | 2026
shell_test.go

Tests for the interactive console, mostly for when it refuses to leave

busy() holds the instance lock as a run does, in a state directory of its own,
so no test disturbs a real khaos. Leaving itself ends the process, so only the
refusal is tested.

Tests:
  A credential with backslashes reaches its command unchanged
  --no-color counts for one command, and the next one has color again
  exit and the end of input refuse with the same reason while a run is going on
  A closed terminal does not make khaos ask again at full speed

Connects to:
  shell.go - the code under test
  lock_unix.go, statedir.go - hold the lock
*/

package shell

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/khaos/internal/cli"
	"github.com/CarterPerez-dev/khaos/internal/lock"
	"github.com/CarterPerez-dev/khaos/internal/statedir"
	"github.com/CarterPerez-dev/khaos/internal/theme"
)

func TestConsolePreservesCredentialBackslashes(t *testing.T) {
	app := newConsole(io.Discard)
	menu := app.ActiveMenu()
	var got []string
	menu.SetCommands(func() *cobra.Command {
		root := &cobra.Command{Use: "khaos"}
		root.AddCommand(&cobra.Command{
			Use: "capture",
			Run: func(_ *cobra.Command, args []string) { got = args },
		})
		return root
	})
	err := menu.RunCommandLine(
		context.Background(), `capture C:\secrets\ "a b" password\`,
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`C:\secrets\`, "a b", `password\`}
	if !slices.Equal(got, want) {
		t.Fatalf("arguments = %q, want %q", got, want)
	}
}

func TestNoColorHoldsForTheConsoleCommandItWasGivenTo(t *testing.T) {
	var screen bytes.Buffer
	menu := newConsole(theme.NewWriter(&screen, []string{
		"CLICOLOR_FORCE=1", "TERM=xterm-256color", "COLORTERM=truecolor",
	})).ActiveMenu()

	for _, each := range []struct {
		line    string
		colored bool
	}{
		{"banner", true},
		{"banner --" + cli.FlagNoColor, false},
		{"banner --" + cli.FlagNoColor + "=T", false},
		{"banner", true},
	} {
		screen.Reset()
		if err := menu.RunCommandLine(t.Context(), each.line); err != nil {
			t.Fatal(err)
		}
		if screen.Len() == 0 {
			t.Fatalf("%q printed nothing", each.line)
		}
		if colored := strings.Contains(
			screen.String(), "\x1b[",
		); colored != each.colored {
			t.Errorf(
				"%q is colored: %v, want %v", each.line, colored, each.colored,
			)
		}
	}
}

func busy(t *testing.T) {
	t.Helper()

	t.Setenv(statedir.EnvStateDir, t.TempDir())

	paths, err := statedir.Default()
	if err != nil {
		t.Fatalf("resolve the state dir: %v", err)
	}

	held, err := lock.Acquire(paths.Lock())
	if err != nil {
		t.Fatalf("hold the instance lock: %v", err)
	}

	t.Cleanup(func() { _ = held.Release() })
}

func TestIdleIsFalseWhileARunHoldsTheLock(t *testing.T) {
	busy(t)

	if idle() {
		t.Fatal(
			"idle() was true while the instance lock was held, so every guard " +
				"built on it is inert and the rest of this file proves nothing",
		)
	}
}

func TestInterruptSaysWhyItWillNotLeave(t *testing.T) {
	busy(t)

	var out bytes.Buffer

	leaveOrSayWhyNot(&out)

	said := out.String()

	if said == "" {
		t.Fatal(
			"the interrupt path printed nothing while a fault was outstanding; " +
				"an operator who gets no answer concludes the key did not register",
		)
	}

	if !strings.Contains(said, ErrBusy.Error()) {
		t.Fatalf(
			"the interrupt path printed %q, which does not carry ErrBusy; the "+
				"operator needs the reason, not just some output",
			said,
		)
	}
}

func TestAClosedTerminalDoesNotSpinWhileARunFinishes(t *testing.T) {
	const window, most = 500 * time.Millisecond, 10

	busy(t)

	refusals := 0
	for start := time.Now(); time.Since(start) < window; refusals++ {
		leaveOrSayWhyNot(io.Discard)
	}

	if refusals > most {
		t.Fatalf(
			"the console asked to leave %d times in %s, which keeps a core busy until the run is done",
			refusals,
			window,
		)
	}
}

func TestExitAndInterruptRefuseAlike(t *testing.T) {
	busy(t)

	var typed bytes.Buffer

	command := newExitCmd(&typed)
	command.SetOut(&typed)
	command.SetErr(&typed)

	commandErr := command.RunE(command, nil)
	if commandErr == nil {
		t.Fatal("`exit` returned no error while a fault was outstanding")
	}

	var interrupted bytes.Buffer

	leaveOrSayWhyNot(&interrupted)

	if !strings.Contains(interrupted.String(), commandErr.Error()) {
		t.Fatalf(
			"`exit` refused with %q but the interrupt said %q; one guard has to "+
				"produce one answer",
			commandErr,
			interrupted.String(),
		)
	}
}
