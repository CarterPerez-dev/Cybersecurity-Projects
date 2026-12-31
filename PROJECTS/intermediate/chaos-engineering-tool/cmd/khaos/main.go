/*
©AngelaMos | 2026
main.go

Entry point of khaos, which opens the console or runs a single command

The console needs a terminal on both ends and no arguments. Its context is one
that no signal cancels, because a cancelled one would end every later command as
well. A panic ends here with exit code 70, after every deferred revert has run.
SIGPIPE is caught, because khaos would otherwise die before its revert once
nobody reads its output. Ignoring it would not do, since the programs that khaos
starts would then ignore it too.

Connects to:
  shell.go - runs the console, and Ending() has the signals that end khaos
  root.go, emit.go (cli) - the commands, and ExitCode() for what went wrong
  refuse.go (dockerx) - a Refusal can say how to fix it
  profile.go, version.go - the writer for stdout, and the name before an error
*/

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
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)

	os.Exit(guarded(execute))
}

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

func fd(file *os.File) int {
	return int(file.Fd()) //nolint:gosec // bounded by RLIMIT_NOFILE
}

func fail(err error) int {
	code := cli.ExitCode(err)

	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(os.Stderr, errorFormat, version.Name, errInterrupted)

		return code
	}

	fmt.Fprintf(os.Stderr, errorFormat, version.Name, err)
	printFix(err)

	return code
}

func printFix(err error) {
	var refusal *dockerx.Refusal
	if errors.As(err, &refusal) && refusal.Fix != "" {
		fmt.Fprintf(os.Stderr, fixFormat, refusal.Fix)
	}
}
