// ©AngelaMos | 2026
// shell_test.go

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

// The console hands every command the same writer, so what one of them asks for
// must not outlast it.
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

// busy holds the instance lock for the duration of a test, which is what a live
// run holds while it owns a fault. The state dir is redirected first so the
// test cannot take the lock out from under a khaos the operator is running.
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

// The EOF interrupt cannot return leave's error the way the `exit` command does,
// so it has to say it: an operator whose Ctrl-D does nothing and prints nothing
// is not told that a fault is outstanding.
//
// Only the refusal path is exercised. The accepting path ends in os.Exit, which
// cannot be observed from inside the test binary.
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

// A terminal that has closed answers every read with an end of file, so the
// console asks to leave again as soon as it has been refused.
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

// Both ways out have to give the same answer. The exit command and the EOF
// interrupt share one guard, so a reader comparing them must not find two
// different behaviours for the same outstanding fault.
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
