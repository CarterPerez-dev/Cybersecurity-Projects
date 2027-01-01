/*
©AngelaMos | 2026
statedir.go

Finds the folder for khaos's journal, its lock and the saved runs

KHAOS_STATE_DIR comes first, then the folder khaos in XDG_STATE_HOME, then
~/.local/state/khaos. If there is no home directory either, Resolve returns an
error and does not guess.

Key exports:
  Default, Resolve - Look in the environment, or in what the caller passes
  Paths - The folder, and where everything in it is
  EnvStateDir, EnvXDGState - The names of the two variables

Connects to:
  workspace.go - opens the journal and takes the lock
  history.go - lists and shows the saved runs
  shell.go - tries the lock to see whether a run still holds a fault
*/

package statedir

import (
	"errors"
	"os"
	"path/filepath"
)

const (
	EnvStateDir = "KHAOS_STATE_DIR"
	EnvXDGState = "XDG_STATE_HOME"

	dirName      = "khaos"
	fallbackPath = ".local/state"

	journalName = "journal.jsonl"
	lockName    = "khaos.lock"
)

var ErrUnresolvable = errors.New(
	"no state directory could be resolved: set " + EnvStateDir + " or " + EnvXDGState,
)

type Paths struct {
	Root string
}

func Resolve(getenv func(string) string, home string) (Paths, error) {
	if dir := getenv(EnvStateDir); dir != "" {
		return Paths{Root: dir}, nil
	}

	if dir := getenv(EnvXDGState); dir != "" {
		return Paths{Root: filepath.Join(dir, dirName)}, nil
	}

	if home == "" {
		return Paths{}, ErrUnresolvable
	}

	return Paths{Root: filepath.Join(home, fallbackPath, dirName)}, nil
}

func Default() (Paths, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	return Resolve(os.Getenv, home)
}

func (p Paths) Journal() string {
	return filepath.Join(p.Root, journalName)
}

func (p Paths) Runs() string {
	return filepath.Join(p.Root, "runs")
}

func (p Paths) Run(id string) string {
	return filepath.Join(p.Runs(), id)
}

func (p Paths) Settle() string {
	return p.Journal() + ".settle"
}

func (p Paths) Lock() string {
	return filepath.Join(p.Root, lockName)
}
