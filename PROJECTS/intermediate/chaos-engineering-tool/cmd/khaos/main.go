// ©AngelaMos | 2026
// main.go

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"golang.org/x/term"

	"github.com/CarterPerez-dev/khaos/internal/cli"
	"github.com/CarterPerez-dev/khaos/internal/dockerx"
	"github.com/CarterPerez-dev/khaos/internal/shell"
	"github.com/CarterPerez-dev/khaos/internal/theme"
	"github.com/CarterPerez-dev/khaos/internal/version"
)

const (
	errorFormat = "%s: %v\n"
	fixFormat   = "       fix: %s\n"
	panicFormat = "       cause: %v\n"
)

var internalFailure = errors.New(
	"khaos hit a bug and stopped; run `khaos reclaim` to verify recovery and retry any unfinished rollback",
)

var errInterrupted = errors.New(
	"interrupted before the run could reach a verdict",
)

func main() {
	// A Go program is ended by a write to a pipe that nobody reads any more, and
	// khaos says that it is reverting before it does. Caught and not ignored,
	// because a child process inherits a signal that is ignored.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)

	os.Exit(guarded(execute))
}

// guarded is the boundary that makes CodeInternal reachable, so a bug exits
// 70 rather than with whatever status the runtime chose.
//
// Recovering HERE and nowhere deeper is deliberate: the panic still unwinds
// every frame below, so every deferred revert, lease release and lock
// handoff runs as it does on any other error path.
func guarded(run func() int) (code int) {
	defer func() {
		recovered := recover()
		if recovered == nil {
			return
		}

		fmt.Fprintf(os.Stderr, errorFormat, version.Name, internalFailure)
		fmt.Fprintf(os.Stderr, panicFormat, recovered)
		fmt.Fprint(os.Stderr, string(debug.Stack()))

		code = cli.CodeInternal
	}()

	return run()
}

func execute() int {
	args := os.Args[1:]
	out := theme.NewWriter(os.Stdout, os.Environ())

	// The console traps signals for one command at a time. A context that a
	// signal cancels would stay cancelled for every command after that one.
	if interactive(args, os.Stdin, os.Stdout) {
		if err := shell.Run(context.Background(), out); err != nil {
			return fail(err)
		}
		return cli.CodeOK
	}

	ctx, stop := signal.NotifyContext(
		context.Background(),
		append(shell.Ending(), os.Interrupt)...,
	)
	defer stop()

	root := cli.NewRoot()
	root.SetOut(out)
	root.SetErr(os.Stderr)
	root.SetArgs(args)

	if err := root.ExecuteContext(ctx); err != nil {
		return fail(err)
	}

	return cli.CodeOK
}

func interactive(args []string, stdin, stdout *os.File) bool {
	if len(args) > 0 {
		return false
	}
	return term.IsTerminal(fd(stdin)) && term.IsTerminal(fd(stdout))
}

// fd narrows a descriptor for the syscall wrappers that want an int.
// RLIMIT_NOFILE bounds it far below MaxInt, so it cannot overflow.
func fd(file *os.File) int {
	return int(file.Fd()) //nolint:gosec // bounded by RLIMIT_NOFILE
}

// fail maps an error to an exit code, and the ORDER is the contract: the state
// khaos left the target in outranks the verdict, and both outrank interruption.
// errors.Join carries several at once, so the first match decides.
//
// A finished run arrives carrying its own code, because the precedence among
// verdict outcomes is decided once where the run ends rather than re-derived
// by a chain here that grows with every epistemic value. The checks below it
// are for errors that never reached a verdict at all.
// fail decides what the operator READS. What the process RETURNS is decided
// by cli.ExitCode, the same classification the run record carries, so the
// status and the artifact cannot disagree.
func fail(err error) int {
	code := cli.ExitCode(err)

	// Cancellation gets its own wording, because "context canceled" is Go's
	// phrasing for a decision the operator made.
	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, errorFormat, version.Name, errInterrupted)

		return code
	}

	fmt.Fprintf(os.Stderr, errorFormat, version.Name, err)
	printFix(err)

	return code
}

// printFix is for a refusal that names a way out, which is every refusal
// predicate and every unrevertable fault.
func printFix(err error) {
	var refusal *dockerx.Refusal
	if errors.As(err, &refusal) && refusal.Fix != "" {
		fmt.Fprintf(os.Stderr, fixFormat, refusal.Fix)
	}
}
