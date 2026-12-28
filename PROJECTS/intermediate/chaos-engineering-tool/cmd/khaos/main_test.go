// ©AngelaMos | 2026
// main_test.go

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/khaos/internal/cli"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/run"
)

func notATTY(t *testing.T) *os.File {
	t.Helper()

	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatalf("open %s: %v", os.DevNull, err)
	}
	t.Cleanup(func() { _ = f.Close() })

	return f
}

func pipeEnd(t *testing.T) *os.File {
	t.Helper()

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	t.Cleanup(func() {
		_ = reader.Close()
		_ = writer.Close()
	})

	return reader
}

// A script or a CI job that runs khaos without a command gets the help, and only
// somebody at a terminal gets the console.
func TestTheConsoleOpensOnlyWithATerminalOnBothEnds(t *testing.T) {
	_, screen := pseudoTerminal(t)
	pipe, null := pipeEnd(t), notATTY(t)

	for name, each := range map[string]struct {
		args          []string
		stdin, stdout *os.File
		want          bool
	}{
		"a terminal on both ends":   {nil, screen, screen, true},
		"input from a pipe":         {nil, pipe, screen, false},
		"no input":                  {nil, null, screen, false},
		"output to a pipe":          {nil, screen, pipe, false},
		"output to nowhere":         {nil, screen, null, false},
		"no terminal at all":        {nil, null, null, false},
		"a command on the terminal": {[]string{"version"}, screen, screen, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := interactive(
				each.args, each.stdin, each.stdout,
			); got != each.want {
				t.Fatalf("the console opens: %v, want %v", got, each.want)
			}
		})
	}
}

func TestNoColorWinsOverAnEnvironmentThatForcesIt(t *testing.T) {
	for name, each := range map[string]struct {
		args    []string
		colored bool
	}{
		"without the flag":        {[]string{"banner"}, true},
		"with the flag off":       {[]string{"banner", "--no-color=F"}, true},
		"behind the command":      {[]string{"banner", "--no-color"}, false},
		"in front of the command": {[]string{"--no-color", "banner"}, false},
		"with a value":            {[]string{"banner", "--no-color=T"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			khaos := exec.CommandContext(t.Context(), os.Args[0], each.args...)
			khaos.Env = []string{
				actAsKhaos + "=1", "HOME=" + t.TempDir(),
				"CLICOLOR_FORCE=1", "TERM=xterm-256color",
			}
			said, err := khaos.Output()
			if err != nil || len(said) == 0 {
				t.Fatalf("khaos said %q (%v)", said, err)
			}
			if colored := bytes.Contains(
				said, []byte("\x1b["),
			); colored != each.colored {
				t.Fatalf("colored: %v, want %v", colored, each.colored)
			}
		})
	}
}

// Exit-code priority. Anything about the state khaos left the target in has to
// outrank anything about the verdict, and both outrank interruption.
//
// errors.Join carries several at once, and the first branch that matches wins:
// with cancellation in front, an interrupted run that also failed to revert its
// fault would say "interrupted" and nothing about the rollback.
func TestRollbackFailureOutranksEveryOtherExitCode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"rollback alone", run.ErrRevertFailed, cli.CodeRollback},
		{
			"rollback joined with cancellation",
			errors.Join(context.Canceled, run.ErrRevertFailed),
			cli.CodeRollback,
		},
		{
			"rollback joined with a defect",
			errors.Join(cli.ErrDefectFound, run.ErrRevertFailed),
			cli.CodeRollback,
		},
		{
			"rollback joined with inconclusive",
			errors.Join(cli.ErrInconclusive, run.ErrRevertFailed),
			cli.CodeRollback,
		},
		{
			"a target that never came back",
			cli.ErrNotRecovered,
			cli.CodeRollback,
		},
		{"cancellation alone", context.Canceled, cli.CodeInterrupted},

		// A finished run arrives carrying its own code, which is the shape
		// exitFor actually produces. The bare sentinels below it reach here
		// only from paths that never got a verdict.
		{
			"a defect carrying its code",
			&cli.Exit{
				Code:    cli.CodeDefect,
				Outcome: cli.OutcomeDefect,
				Err:     cli.ErrDefectFound,
			},
			cli.CodeDefect,
		},
		{
			"a rollback failure carrying its code",
			&cli.Exit{
				Code: cli.CodeRollback,
				Err:  run.ErrRevertFailed,
			},
			cli.CodeRollback,
		},
		{
			"an interrupted run carrying its code",
			&cli.Exit{
				Code:    cli.CodeInterrupted,
				Outcome: cli.OutcomeInterrupted,
				Err:     cli.ErrInconclusive,
			},
			cli.CodeInterrupted,
		},
		{
			"a carried code joined with a rollback failure",
			errors.Join(
				&cli.Exit{Code: cli.CodeDefect, Err: cli.ErrDefectFound},
				run.ErrRevertFailed,
			),
			cli.CodeRollback,
		},
		{"defect alone, with no code", cli.ErrDefectFound, cli.CodeUsage},
		{"anything else", errors.New("something broke"), cli.CodeUsage},
	}

	for _, each := range cases {
		t.Run(each.name, func(t *testing.T) {
			if got := fail(each.err); got != each.want {
				t.Fatalf("fail(%v) = %d, want %d", each.err, got, each.want)
			}
		})
	}
}

// A refusal can stop a run after the baseline, and then it arrives with the
// code of a verdict. The operator needs the way out of it just the same.
func TestARefusalNamesItsFixWhateverItsCode(t *testing.T) {
	refusal := &dockerx.Refusal{Fix: "recreate it without --rm"}

	for name, err := range map[string]error{
		"a refusal on its own": refusal,
		"a refusal that voided a run": &cli.Exit{
			Code:    cli.CodeVoid,
			Outcome: cli.OutcomeVoid,
			Err:     errors.Join(cli.ErrInconclusive, refusal),
		},
	} {
		t.Run(name, func(t *testing.T) {
			if said := onStderr(t, func() { fail(err) }); !strings.Contains(
				said, "fix: "+refusal.Fix,
			) {
				t.Fatalf("the operator is not told what to do:\n%s", said)
			}
		})
	}
}

func onStderr(t *testing.T, print func()) string {
	t.Helper()

	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = writer
	print()
	os.Stderr = stderr
	_ = writer.Close()

	said, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}

	return string(said)
}

// A bug has to exit 70 rather than with whatever status the runtime chose.
// The deferred cleanup matters more than the code: the panic still unwinds
// every frame, so an applied fault is still reverted on the way out.
func TestAPanicBecomesTheInternalCodeWithCleanupIntact(t *testing.T) {
	reverted := false

	code := guarded(func() int {
		defer func() { reverted = true }()

		panic("a bug in khaos")
	})

	if code != cli.CodeInternal {
		t.Errorf(
			"a recovered panic exited %d, want %d: the taxonomy publishes 70 for exactly this",
			code,
			cli.CodeInternal,
		)
	}

	if !reverted {
		t.Error(
			"a deferred revert did not run while the panic unwound, so khaos would leave the fault applied",
		)
	}
}

// And the boundary is not a blanket: an ordinary run's code passes through
// untouched, or every exit in the taxonomy would collapse to 70.
func TestTheGuardLeavesAnOrdinaryExitAlone(t *testing.T) {
	for _, want := range []int{
		cli.CodeOK,
		cli.CodeDefect,
		cli.CodeRollback,
	} {
		if got := guarded(func() int { return want }); got != want {
			t.Errorf("guarded changed exit %d into %d", want, got)
		}
	}
}
