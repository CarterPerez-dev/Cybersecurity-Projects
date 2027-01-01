/*
©AngelaMos | 2026
root_test.go

Tests for which setting wins, and for the database that a command opens

Tests:
  The config file wins over the wizard, and exported variables win over the file
  --db wins over the config file, and db_path over a nadezhda.db in this folder
  Without any of them the database is the same from every directory
  A relative XDG_DATA_HOME is ignored
  scrape, list, and watch need no home directory if the config names a database
  scrape prints the path of the database

Connects to:
  root.go - the code under test
  credentials.go - Save stores a choice as the wizard would
  harness_test.go - has the lab with a home directory of its own
  ideate_test.go - uses effectiveConfig as well
*/

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
	"github.com/CarterPerez-dev/nadezhda/internal/setup"
)

func effectiveConfig(t *testing.T) config.Config {
	t.Helper()
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestConfigFileBeatsTheSavedWizardChoice(t *testing.T) {
	cases := []struct {
		name     string
		file     string
		enabled  bool
		provider string
		qwenURL  string
	}{
		{"file says nothing about AI", "", true, "openai", "http://saved:1/v1"},
		{"file turns AI off", "ai:\n  enabled: false\n", false, "openai", "http://saved:1/v1"},
		{"file selects the local model", "ai:\n  provider: qwen\n  qwen:\n    base_url: http://file:2/v1\n", true, "qwen", "http://file:2/v1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, "alpha")
			if err := setup.Save(map[string]string{
				setup.EnvProvider: "openai", setup.EnvQwenURL: "http://saved:1/v1",
			}); err != nil {
				t.Fatal(err)
			}
			l.configure(tc.file)
			ai := effectiveConfig(t).AI
			if ai.Enabled != tc.enabled || ai.Provider != tc.provider || ai.Qwen.BaseURL != tc.qwenURL {
				t.Errorf("enabled=%v provider=%q qwen=%q, want %v, %q, %q",
					ai.Enabled, ai.Provider, ai.Qwen.BaseURL, tc.enabled, tc.provider, tc.qwenURL)
			}
		})
	}
}

func TestExportedVariablesBeatTheConfigFile(t *testing.T) {
	l := newLab(t, "alpha")
	l.configure("ai:\n  enabled: false\n  provider: qwen\n  qwen:\n    base_url: http://file:2/v1\n")
	t.Setenv(setup.EnvProvider, "anthropic")
	t.Setenv(setup.EnvQwenURL, "http://shell:3/v1")
	ai := effectiveConfig(t).AI
	if !ai.Enabled || ai.Provider != "anthropic" || ai.Qwen.BaseURL != "http://shell:3/v1" {
		t.Errorf("enabled=%v provider=%q qwen=%q, want the exported values", ai.Enabled, ai.Provider, ai.Qwen.BaseURL)
	}
}

func TestDatabaseIsTheSameFromEveryDirectory(t *testing.T) {
	newLab(t, "alpha")
	set(t, &flagConfig, "")
	t.Chdir(t.TempDir())
	first := effectiveConfig(t).DBPath
	t.Chdir(t.TempDir())
	second := effectiveConfig(t).DBPath

	want := filepath.Join(os.Getenv("XDG_DATA_HOME"), "nadezhda", "nadezhda.db")
	if first != want || second != want {
		t.Errorf("db_path = %q, then %q from another directory, want %q both times", first, second, want)
	}
	if info, err := os.Stat(filepath.Dir(want)); err != nil {
		t.Error(err)
	} else if info.Mode().Perm() != 0o700 {
		t.Errorf("data directory mode = %o, want 700", info.Mode().Perm())
	}
}

func TestDatabaseLocationPrecedence(t *testing.T) {
	l := newLab(t, "alpha")
	t.Chdir(t.TempDir())
	if err := os.WriteFile("nadezhda.db", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	set(t, &flagConfig, "")
	if got := effectiveConfig(t).DBPath; got != "nadezhda.db" {
		t.Errorf("db_path = %q, want the database that is already in this directory", got)
	}
	set(t, &flagConfig, filepath.Join(l.dir, "config.yaml"))
	if got := effectiveConfig(t).DBPath; got != l.dbPath {
		t.Errorf("db_path = %q, want %q from the config file", got, l.dbPath)
	}
	set(t, &flagDB, "flag.db")
	if got := effectiveConfig(t).DBPath; got != "flag.db" {
		t.Errorf("db_path = %q, want the --db flag", got)
	}
}

func TestRelativeDataHomeIsIgnored(t *testing.T) {
	newLab(t, "alpha")
	set(t, &flagConfig, "")
	t.Chdir(t.TempDir())
	t.Setenv("XDG_DATA_HOME", "relative")
	want := filepath.Join(os.Getenv("HOME"), ".local", "share", "nadezhda", "nadezhda.db")
	if got := effectiveConfig(t).DBPath; got != want {
		t.Errorf("db_path = %q, want %q", got, want)
	}
}

func TestNewsCommandsNeedNoHomeDirectory(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &scrapeNoEnrich, true)
	set(t, &watchNoEnrich, true)
	for _, key := range []string{"HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME"} {
		t.Setenv(key, "")
	}
	l.publish("alpha", story{"Router flaw", "https://alpha.example/1", "", hoursAgo(1)})
	l.mustRun(runScrape)
	if out := l.mustRun(runList); !strings.Contains(out, "Router flaw") {
		t.Errorf("list does not have the story:\n%s", out)
	}
	l.watchCycle()
}

func TestScrapeSaysWhereItStoresTheNews(t *testing.T) {
	l := newLab(t, "alpha")
	set(t, &scrapeNoEnrich, true)
	if out := l.mustRun(runScrape); !strings.Contains(out, l.dbPath) {
		t.Errorf("scrape does not name the database:\n%s", out)
	}
}
