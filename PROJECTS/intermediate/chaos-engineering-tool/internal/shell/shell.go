// ©AngelaMos | 2026
// shell.go

package shell

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/reeflective/console"
	"github.com/spf13/cobra"

	"github.com/CarterPerez-dev/khaos/internal/banner"
	"github.com/CarterPerez-dev/khaos/internal/cli"
	"github.com/CarterPerez-dev/khaos/internal/lock"
	"github.com/CarterPerez-dev/khaos/internal/statedir"
	"github.com/CarterPerez-dev/khaos/internal/version"
)

const (
	historyName = "local"
	historyFile = ".khaos_history"

	exitShort = "leave the khaos console"
	exitLong  = `exit leaves the console.

It refuses while a fault is still applied or still being reverted, because
leaving at that moment would abandon the rollback and report success.`

	newline  = "\n"
	exitCode = 0

	refusalPause = 100 * time.Millisecond
)

var ErrBusy = errors.New(
	"a khaos run is still holding or reverting a fault; wait for it to finish, then exit again",
)

func Run(ctx context.Context, out io.Writer) error {
	app := newConsole(out)
	if path, ok := historyPath(); ok {
		app.ActiveMenu().AddHistorySourceFile(historyName, path)
	}

	ending := Ending()
	app.Signals = append(app.Signals, ending...)
	endAfterCommands(ending)

	return app.StartContext(ctx)
}

// Ending is every signal that means khaos itself has to go. A hangup the parent
// chose to ignore is left out, because trapping it would undo what nohup is for.
func Ending() []os.Signal {
	ending := []os.Signal{syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		ending = append(ending, syscall.SIGHUP)
	}

	return ending
}

// endAfterCommands replaces the default action, which would end khaos in the
// middle of a rollback: the one this signal has just started, or one that an
// earlier ctrl-c left running behind the prompt. Raising the signal again once
// they are done is what shows the parent how khaos ended.
func endAfterCommands(ending []os.Signal) {
	var commands sync.RWMutex
	cobra.OnInitialize(commands.RLock)
	cobra.OnFinalize(commands.RUnlock)

	received := make(chan os.Signal, 1)
	signal.Notify(received, ending...)

	go func() {
		caught := <-received
		commands.Lock()
		signal.Reset(caught)

		if number, ok := caught.(syscall.Signal); ok {
			_ = syscall.Kill(os.Getpid(), number)
		}
	}()
}

func newConsole(out io.Writer) *console.Console {
	app := console.New(version.Name)
	app.SetEscapeMode(console.EscapeLiteral)
	app.NewlineBefore = true
	app.NewlineAfter = true

	app.SetPrintLogo(func(*console.Console) {
		_ = banner.Write(out)
	})

	menu := app.ActiveMenu()
	menu.SetCommands(func() *cobra.Command {
		root := cli.NewRoot()
		root.SetOut(out)
		root.SetErr(out)
		root.AddCommand(newExitCmd(out))
		return root
	})

	menu.AddInterrupt(io.EOF, func(*console.Console) {
		leaveOrSayWhyNot(out)
	})

	return app
}

func newExitCmd(out io.Writer) *cobra.Command {
	return &cobra.Command{
		Use:     "exit",
		Aliases: []string{"quit"},
		Short:   exitShort,
		Long:    exitLong,
		Args:    cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			return leave(out)
		},
	}
}

// leaveOrSayWhyNot is the interrupt path's leave. The callback cannot return an
// error, so a refusal has to be written here or Ctrl-D is a silent no-op.
//
// The pause is for a terminal that has closed, which answers every read with
// another end of file for as long as the rollback takes.
func leaveOrSayWhyNot(out io.Writer) {
	if err := leave(out); err != nil {
		_, _ = io.WriteString(out, err.Error()+newline)
		time.Sleep(refusalPause)
	}
}

func leave(out io.Writer) error {
	if !idle() {
		return ErrBusy
	}

	_, _ = io.WriteString(out, newline)
	os.Exit(exitCode)

	return nil
}

func idle() bool {
	paths, err := statedir.Default()
	if err != nil {
		return true
	}

	held, err := lock.Acquire(paths.Lock())
	if err != nil {
		return false
	}

	return held.Release() == nil
}

func historyPath() (string, bool) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false
	}
	return filepath.Join(home, historyFile), true
}
