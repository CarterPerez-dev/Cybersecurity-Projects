/*
©AngelaMos | 2026
config_test.go

Tests for the defaults, and for what a config file may contain

The list of models that their providers shut down is kept by hand, so
TestDefaultModelsHaveNoShutdownDate knows only those.

Tests:
  AI is off by default, and the ranking weights add up to 1
  No default model is on the list of those that are shut down
  A file changes only what it sets, and an empty one changes nothing
  A missing file, an unknown key, and a number that cannot work are errors
  Selected returns the settings of the chosen provider

Connects to:
  config.go - the code under test
*/

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadYAML(t *testing.T, content string, base Config) (Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path, base)
}

func TestDefaultHasSaneValues(t *testing.T) {
	c := Default()
	if c.AI.Enabled {
		t.Error("ai.enabled must default to false (opt-in)")
	}
	if c.AI.Provider != "qwen" {
		t.Errorf("ai.provider = %q, want qwen", c.AI.Provider)
	}
	if c.AI.Qwen.Model != defaultQwenModel {
		t.Errorf("qwen model = %q, want %q", c.AI.Qwen.Model, defaultQwenModel)
	}
	sum := c.Rank.Weights.Recency + c.Rank.Weights.CVSS + c.Rank.Weights.KEV +
		c.Rank.Weights.EPSS + c.Rank.Weights.Velocity + c.Rank.Weights.Source +
		c.Rank.Weights.Keyword
	if sum < 0.99 || sum > 1.01 {
		t.Errorf("rank weights sum = %v, want ~1.0", sum)
	}
}

func TestDefaultModelsHaveNoShutdownDate(t *testing.T) {
	shutdowns := map[string]string{
		"gemini-2.5-flash": "2026-12-01",
		"gpt-4o-mini":      "2027-01-14",
	}
	ai := Default().AI
	for _, p := range []Provider{ai.OpenAI, ai.Gemini, ai.Anthropic} {
		if date, found := shutdowns[p.Model]; found {
			t.Errorf("default model %s is shut down on %s", p.Model, date)
		}
	}
}

func TestLoadWithoutAPathReturnsTheBase(t *testing.T) {
	base := Default()
	base.AI.Provider = "gemini"
	c, err := Load("", base)
	if err != nil || c.AI.Provider != "gemini" {
		t.Errorf("Load(\"\") = provider %q, %v; want the base unchanged", c.AI.Provider, err)
	}
}

func TestLoadReportsAMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nadezda.yaml")
	if _, err := Load(path, Default()); err == nil || !strings.Contains(err.Error(), path) {
		t.Errorf("err = %v, want one that names %s", err, path)
	}
}

func TestLoadReportsUnknownKeys(t *testing.T) {
	_, err := loadYAML(t, "watch:\n  webhook: https://hooks.example/x\n", Default())
	if err == nil || !strings.Contains(err.Error(), "webhook") {
		t.Errorf("err = %v, want one that names the unknown key", err)
	}
}

func TestLoadAcceptsAnEmptyFile(t *testing.T) {
	for _, content := range []string{"", "# nothing here yet\n"} {
		if c, err := loadYAML(t, content, Default()); err != nil || c.Fetch != Default().Fetch {
			t.Errorf("Load(%q) = %+v, %v; want the defaults", content, c.Fetch, err)
		}
	}
}

func TestLoadKeepsWhatTheFileDoesNotSet(t *testing.T) {
	base := Default()
	base.AI.Enabled, base.AI.Provider = true, "openai"
	c, err := loadYAML(t, "ai:\n  provider: qwen\n", base)
	if err != nil {
		t.Fatal(err)
	}
	if !c.AI.Enabled || c.AI.Provider != "qwen" {
		t.Errorf("ai = enabled %v, provider %q; want the base's true and the file's qwen", c.AI.Enabled, c.AI.Provider)
	}
}

func TestSelectedProvider(t *testing.T) {
	ai := Default().AI
	for name, want := range map[string]*Provider{
		"qwen": &ai.Qwen, "openai": &ai.OpenAI, "gemini": &ai.Gemini, "anthropic": &ai.Anthropic,
	} {
		ai.Provider = name
		if got := ai.Selected(); got != want {
			t.Errorf("Selected() for %s = %+v, want %+v", name, got, want)
		}
	}
}

func TestLoadOverridesDefaults(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	body := `
db_path: /tmp/custom.db
watchlist: [fortinet, "cisco ios"]
fetch:
  workers: 4
ai:
  enabled: true
  provider: anthropic
  anthropic:
    model: claude-sonnet-4-6
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path, Default())
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.DBPath != "/tmp/custom.db" {
		t.Errorf("db_path = %q, want /tmp/custom.db", c.DBPath)
	}
	if len(c.Watchlist) != 2 || c.Watchlist[0] != "fortinet" {
		t.Errorf("watchlist = %v", c.Watchlist)
	}
	if c.Fetch.Workers != 4 {
		t.Errorf("workers = %d, want 4", c.Fetch.Workers)
	}
	if !c.AI.Enabled || c.AI.Provider != "anthropic" {
		t.Errorf("ai override failed: %+v", c.AI)
	}
	if c.AI.Anthropic.Model != "claude-sonnet-4-6" {
		t.Errorf("anthropic model = %q, want claude-sonnet-4-6", c.AI.Anthropic.Model)
	}
	if c.AI.Qwen.Model != defaultQwenModel {
		t.Errorf("unset qwen model should keep default, got %q", c.AI.Qwen.Model)
	}
}

func TestValidateRejectsBadProvider(t *testing.T) {
	if _, err := loadYAML(t, "ai:\n  provider: llama\n", Default()); err == nil {
		t.Error("expected error for invalid ai.provider")
	}
}

func TestValidateRejectsLookbackBelowWindow(t *testing.T) {
	if _, err := loadYAML(t, "cluster:\n  window_hours: 72\n  lookback_hours: 24\n", Default()); err == nil {
		t.Error("expected error when lookback_hours < window_hours")
	}
}

func TestValidateRejectsATitleThresholdBelowOne(t *testing.T) {
	for _, threshold := range []string{"0", "-1"} {
		if _, err := loadYAML(t, "cluster:\n  title_match_threshold: "+threshold+"\n", Default()); err == nil {
			t.Errorf("expected an error for title_match_threshold: %s, for which headlines need not share a word", threshold)
		}
	}
	if c, err := loadYAML(t, "cluster:\n  title_match_threshold: 1\n", Default()); err != nil || c.Cluster.TitleMatch != 1 {
		t.Errorf("title_match_threshold = %d, %v; want the 1 of the file", c.Cluster.TitleMatch, err)
	}
}

func TestValidateRejectsNegativeRetries(t *testing.T) {
	if _, err := loadYAML(t, "fetch:\n  max_retries: -1\n", Default()); err == nil {
		t.Error("expected error for max_retries: -1, with which no feed is ever requested")
	}
	if _, err := loadYAML(t, "fetch:\n  max_retries: 0\n", Default()); err != nil {
		t.Errorf("max_retries: 0 means one attempt and is valid: %v", err)
	}
}
