/*
©AngelaMos | 2026
paths.go

Where the saved credentials and the database are on this machine

The credentials are in the config directory of the user: $XDG_CONFIG_HOME or
~/.config on Linux, ~/Library/Application Support on macOS. The database is the
nadezhda.db of the current directory if there is one. Otherwise it is in
$XDG_DATA_HOME or ~/.local/share, in a folder that DatabasePath creates. A
relative $XDG_DATA_HOME is ignored.

Key exports:
  ConfigDir, CredentialsPath - Folder and file of the saved credentials
  DatabasePath - Used if neither --db nor the config file names a database

Connects to:
  root.go - loadConfig calls DatabasePath
  credentials.go, wizard.go - call CredentialsPath
*/

package setup

import (
	"fmt"
	"os"
	"path/filepath"
)

const (
	appDir          = "nadezhda"
	credentialsFile = "credentials"
	databaseFile    = "nadezhda.db"
	envDataHome     = "XDG_DATA_HOME"
	dirPerm         = 0o700
	filePerm        = 0o600
)

func ConfigDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("setup: locate config dir: %w", err)
	}
	return filepath.Join(base, appDir), nil
}

func CredentialsPath() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, credentialsFile), nil
}

func DatabasePath() (string, error) {
	if _, err := os.Stat(databaseFile); err == nil {
		return databaseFile, nil
	}
	base := os.Getenv(envDataHome)
	if !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("setup: no place for the database, set --db or db_path: %w", err)
		}
		base = filepath.Join(home, ".local", "share")
	}
	dir := filepath.Join(base, appDir)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return "", fmt.Errorf("setup: create data dir: %w", err)
	}
	return filepath.Join(dir, databaseFile), nil
}
