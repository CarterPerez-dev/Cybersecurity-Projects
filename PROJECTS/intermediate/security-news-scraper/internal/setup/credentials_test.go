/*
©AngelaMos | 2026
credentials_test.go

Tests for what the credentials file keeps, and what of it reaches the program

Tests:
  A second save keeps the values of the first
  The file has mode 0600 and its folder 0700, also if the file was open to others
  A save that fails leaves no copy of the keys behind
  A variable of the shell wins over the file, even an empty one
  The provider and the Ollama address are returned and not exported
  Names like LD_PRELOAD, comments, and broken lines are skipped
  Load works without a config directory, and Save does not

Connects to:
  credentials.go - the code under test
  paths.go - has the folder and the path
*/

package setup

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCredentialsRoundTripAndPerms(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())

	if err := Save(map[string]string{"OPENAI_API_KEY": "sk-abc", EnvProvider: "openai"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := Save(map[string]string{"GEMINI_API_KEY": "gem-1"}); err != nil {
		t.Fatalf("Save merge: %v", err)
	}

	path, _ := CredentialsPath()
	kv, err := readCredentials(path)
	if err != nil {
		t.Fatalf("readCredentials: %v", err)
	}
	if kv["OPENAI_API_KEY"] != "sk-abc" || kv[EnvProvider] != "openai" || kv["GEMINI_API_KEY"] != "gem-1" {
		t.Errorf("merge lost data: %v", kv)
	}

	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Errorf("credentials perm = %o, want 600", perm)
	}
}

func TestLoadEnvWins(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := Save(map[string]string{"OPENAI_API_KEY": "fromfile", "NADEZHDA_TEST_ONLY": "x"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENAI_API_KEY", "fromenv")
	defer os.Unsetenv("NADEZHDA_TEST_ONLY")

	if _, err := Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := os.Getenv("OPENAI_API_KEY"); got != "fromenv" {
		t.Errorf("OPENAI_API_KEY = %q, want fromenv (env must win over file)", got)
	}
	if got := os.Getenv("NADEZHDA_TEST_ONLY"); got != "x" {
		t.Errorf("NADEZHDA_TEST_ONLY = %q, want x (unset var loads from file)", got)
	}
}

func TestReadCredentialsSkipsCommentsAndBlanks(t *testing.T) {
	path := t.TempDir() + "/creds"
	content := "# header\n\nOPENAI_API_KEY=sk-1\n  # indented comment\nbadline_no_sep\nGEMINI_API_KEY = gem-2 \n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	kv, err := readCredentials(path)
	if err != nil {
		t.Fatal(err)
	}
	if kv["OPENAI_API_KEY"] != "sk-1" || kv["GEMINI_API_KEY"] != "gem-2" || len(kv) != 2 {
		t.Errorf("parsed = %v, want exactly 2 clean entries", kv)
	}
}

func TestSaveCreatesDir0700AndFile0600(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := Save(map[string]string{"OPENAI_API_KEY": "k"}); err != nil {
		t.Fatal(err)
	}
	dir, _ := ConfigDir()
	if di, _ := os.Stat(dir); di.Mode().Perm() != 0o700 {
		t.Errorf("config dir perms = %o, want 700", di.Mode().Perm())
	}
	path, _ := CredentialsPath()
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("credentials perms = %o, want 600", fi.Mode().Perm())
	}
}

func TestSaveTightensExistingLooseFile(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir, _ := ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path, _ := CredentialsPath()
	if err := os.WriteFile(path, []byte("OPENAI_API_KEY=old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Save(map[string]string{"OPENAI_API_KEY": "new"}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("Save left perms %o on a pre-existing 0644 file, want 600", fi.Mode().Perm())
	}
}

func TestFailedSaveLeavesNoCopyOfTheCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeCredentials(path, map[string]string{"OPENAI_API_KEY": "k"}); err == nil {
		t.Fatal("a file replaced a directory")
	}
	if _, err := os.Stat(path + tmpSuffix); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("temporary copy still present: %v", err)
	}
}

func TestLoadRespectsSetEmptyEnv(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := Save(map[string]string{"OPENAI_API_KEY": "fromfile"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENAI_API_KEY", "")
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	if got := os.Getenv("OPENAI_API_KEY"); got != "" {
		t.Errorf("an explicitly-cleared env var was overridden from file: %q", got)
	}
}

func TestLoadReturnsWhatTheConfigFileCanOverride(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	settings := map[string]string{EnvProvider: "qwen", EnvQwenURL: "http://localhost:1/v1"}
	if err := Save(settings); err != nil {
		t.Fatal(err)
	}
	for key := range settings {
		t.Setenv(key, "")
		os.Unsetenv(key)
	}
	saved, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if want := (Saved{Provider: "qwen", QwenURL: "http://localhost:1/v1"}); saved != want {
		t.Errorf("saved = %+v, want %+v", saved, want)
	}
	for key := range settings {
		if value, exported := os.LookupEnv(key); exported {
			t.Errorf("%s=%q was exported, so it would beat the config file", key, value)
		}
		t.Setenv(key, "")
	}
	if saved, err := Load(); err != nil || saved != (Saved{}) {
		t.Errorf("saved = %+v, %v; want nothing while the shell clears both", saved, err)
	}
}

func TestOnlySavingNeedsAConfigDirectory(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "")
	if saved, err := Load(); err != nil || saved != (Saved{}) {
		t.Errorf("Load = %+v, %v; want nothing saved and no error", saved, err)
	}
	if err := Save(map[string]string{EnvProvider: "qwen"}); err == nil {
		t.Error("Save reported success without a place for the file")
	}
}

func TestLoadBlocksDisallowedAndEmptyKeys(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir, _ := ConfigDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path, _ := CredentialsPath()
	if err := os.WriteFile(path, []byte("=orphan\nLD_PRELOAD=/tmp/evil.so\nOPENAI_API_KEY=ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Unsetenv("LD_PRELOAD")
	os.Unsetenv("OPENAI_API_KEY")
	defer os.Unsetenv("LD_PRELOAD")
	defer os.Unsetenv("OPENAI_API_KEY")

	if _, err := Load(); err != nil {
		t.Fatalf("Load must tolerate an empty-key line, got: %v", err)
	}
	if _, set := os.LookupEnv("LD_PRELOAD"); set {
		t.Error("LD_PRELOAD injected from credentials file — allowlist bypass (RCE vector)")
	}
	if os.Getenv("OPENAI_API_KEY") != "ok" {
		t.Error("allowlisted OPENAI_API_KEY not loaded")
	}
}
