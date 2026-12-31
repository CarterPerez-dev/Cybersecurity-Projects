/*
©AngelaMos | 2026
config_test.go

Tests for config/config.go

Tests:
  Load() with explicit path, and empty path (auto-discover)
  An explicit path that does not exist is an error, and one to a
    pyproject.toml reads its [tool.portia] section
  Auto-discovery of .portia.toml from the current directory
  Pyproject.toml [tool.portia] fallback parsing
  Every pyproject.toml key works on its own and leaves the other defaults alone
  Pyproject.toml without [tool.portia] falls back to defaults
  A setting that does not exist is an error that names it, in both file types
    and in every notation that TOML has for it
  The other tools in a pyproject.toml may have any setting
  Allowlist entries compile to regular expressions, unusable ones are errors
  DefaultTemplate and PyprojectTemplate produce expected section markers
  Every commented-out example in both templates loads, with rule IDs that exist
    and an allowlist that compiles
  .portia.toml.example is what "portia init" writes
  Invalid TOML returns a parse error that names the file, in both file types
*/

package config

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/portia/internal/rules"
)

func TestLoadExplicitPath(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "portia.toml")

	content := `
[rules]
disable = ["generic-password"]

[scan]
max_file_size = 2097152
excludes = ["vendor/", "*.test.js"]

[output]
format = "json"
verbose = true

[hibp]
enabled = true
`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))

	cfg, err := Load(path)
	require.NoError(t, err)
	require.NotNil(t, cfg)

	assert.Equal(t, []string{"generic-password"}, cfg.Rules.Disable)
	assert.Equal(t, int64(2097152), cfg.Scan.MaxFileSize)
	assert.Equal(t, []string{"vendor/", "*.test.js"}, cfg.Scan.Excludes)
	assert.Equal(t, "json", cfg.Output.Format)
	assert.True(t, cfg.Output.Verbose)
	assert.True(t, cfg.HIBP.Enabled)
}

func TestLoadNonexistentExplicitPath(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"portia.toml", "pyproject.toml"} {
		path := filepath.Join(t.TempDir(), name)
		cfg, err := Load(path)
		require.ErrorIs(t, err, os.ErrNotExist)
		assert.Contains(t, err.Error(), path)
		assert.Nil(t, cfg)
	}
}

func TestLoadExplicitPyproject(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "pyproject.toml")
	require.NoError(t, os.WriteFile(
		path, []byte("[tool.portia.scan]\ndepth = 7\n"), 0o644,
	))

	cfg, err := Load(path)
	require.NoError(t, err)
	assert.Equal(t, 7, cfg.Scan.Depth)
}

func TestLoadEmptyPathReturnsDefaults(t *testing.T) {
	dir := t.TempDir()
	origDir, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	defer os.Chdir(origDir) //nolint:errcheck

	cfg, err := Load("")
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.Equal(t, "terminal", cfg.Output.Format)
	assert.Equal(t, int64(1<<20), cfg.Scan.MaxFileSize)
}

func TestLoadDiscoveryFromCurrentDir(t *testing.T) {
	dir := t.TempDir()
	origDir, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	defer os.Chdir(origDir) //nolint:errcheck

	content := `
[output]
format = "sarif"
`
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, DefaultConfigFile),
		[]byte(content), 0o644,
	))

	cfg, err := Load("")
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.Equal(t, "sarif", cfg.Output.Format)
}

func TestLoadPyprojectFallback(t *testing.T) {
	dir := t.TempDir()
	origDir, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	defer os.Chdir(origDir) //nolint:errcheck

	content := `
[project]
name = "myproject"

[tool.portia.output]
format = "json"
verbose = true
`
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "pyproject.toml"),
		[]byte(content), 0o644,
	))

	cfg, err := Load("")
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.Equal(t, "json", cfg.Output.Format)
	assert.True(t, cfg.Output.Verbose)
}

func TestLoadPyprojectIgnoredWhenEmpty(t *testing.T) {
	dir := t.TempDir()
	origDir, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(dir))
	defer os.Chdir(origDir) //nolint:errcheck

	content := `
[project]
name = "myproject"
`
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "pyproject.toml"),
		[]byte(content), 0o644,
	))

	cfg, err := Load("")
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.Equal(t, "terminal", cfg.Output.Format)
}

func loadPyproject(t *testing.T, content string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(
		filepath.Join(dir, "pyproject.toml"),
		[]byte(content), 0o644,
	))
	t.Chdir(dir)
	t.Setenv("HOME", dir)
	return Load("")
}

func TestLoadPyprojectHonorsEachKeyAlone(t *testing.T) {
	tests := map[string]struct {
		content string
		change  func(*Config)
	}{
		"no portia table": {
			"[tool.other]\nx = 1",
			func(*Config) {},
		},
		"empty portia table": {
			"[tool.portia]",
			func(*Config) {},
		},
		"rules.disable": {
			"[tool.portia.rules]\ndisable = [\"jwt-token\"]",
			func(c *Config) { c.Rules.Disable = []string{"jwt-token"} },
		},
		"rules.enable": {
			"[tool.portia.rules]\nenable = [\"jwt-token\"]",
			func(c *Config) { c.Rules.Enable = []string{"jwt-token"} },
		},
		"scan.max_file_size": {
			"[tool.portia.scan]\nmax_file_size = 5242880",
			func(c *Config) { c.Scan.MaxFileSize = 5242880 },
		},
		"scan.excludes": {
			"[tool.portia.scan]\nexcludes = [\"docs/\"]",
			func(c *Config) { c.Scan.Excludes = []string{"docs/"} },
		},
		"scan.depth": {
			"[tool.portia.scan]\ndepth = 7",
			func(c *Config) { c.Scan.Depth = 7 },
		},
		"scan.since": {
			"[tool.portia.scan]\nsince = \"2024-01-01\"",
			func(c *Config) { c.Scan.Since = "2024-01-01" },
		},
		"output.format": {
			"[tool.portia.output]\nformat = \"sarif\"",
			func(c *Config) { c.Output.Format = "sarif" },
		},
		"output.verbose": {
			"[tool.portia.output]\nverbose = true",
			func(c *Config) { c.Output.Verbose = true },
		},
		"output.no_color": {
			"[tool.portia.output]\nno_color = true",
			func(c *Config) { c.Output.NoColor = true },
		},
		"hibp.enabled": {
			"[tool.portia.hibp]\nenabled = true",
			func(c *Config) { c.HIBP.Enabled = true },
		},
		"allowlist.paths": {
			"[tool.portia.allowlist]\npaths = [\"docs/\"]",
			func(c *Config) { c.Allowlist.Paths = []string{"docs/"} },
		},
		"allowlist.values": {
			"[tool.portia.allowlist]\nvalues = [\"abc\"]",
			func(c *Config) { c.Allowlist.Values = []string{"abc"} },
		},
		"allowlist.stopwords": {
			"[tool.portia.allowlist]\nstopwords = [\"acme\"]",
			func(c *Config) { c.Allowlist.Stopwords = []string{"acme"} },
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			want := &Config{
				Scan:   ScanConfig{MaxFileSize: 1 << 20},
				Output: OutputConfig{Format: "terminal"},
			}
			tc.change(want)

			got, err := loadPyproject(t, tc.content)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func TestLoadPyprojectReportsMistakes(t *testing.T) {
	for name, content := range map[string]string{
		"syntax error": "[tool.portia.output\nformat = \"json\"",
		"wrong type":   "[tool.portia.scan]\nmax_file_size = \"5MB\"",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := loadPyproject(t, content)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "pyproject.toml")
		})
	}
}

func TestLoadRejectsSettingsItDoesNotKnow(t *testing.T) {
	tests := map[string]struct {
		file    string
		content string
		want    []string
	}{
		"key": {
			DefaultConfigFile, "[scan]\nexclude = [\"src/\"]",
			[]string{"scan.exclude"},
		},
		"table": {
			DefaultConfigFile, "[scna]\ndepth = 1", []string{"scna"},
		},
		"several": {
			DefaultConfigFile,
			"format = \"json\"\n[hibp]\nenable = true\nenabled = true",
			[]string{"format", "hibp.enable"},
		},
		"inline table": {
			DefaultConfigFile, "scan = { exclude = [\"src/\"] }",
			[]string{"scan.exclude"},
		},
		"key in a pyproject": {
			pyprojectFile, "[tool.portia.scan]\nexclude = [\"src/\"]",
			[]string{"scan.exclude"},
		},
		"dotted key in a pyproject": {
			pyprojectFile, "tool.portia.scan.exclude = [\"src/\"]",
			[]string{"scan.exclude"},
		},
		"inline table in a pyproject": {
			pyprojectFile, "[tool]\nportia = { scan = { exclude = [\"a\"] } }",
			[]string{"scan.exclude"},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			t.Setenv("HOME", dir)
			require.NoError(t, os.WriteFile(tc.file, []byte(tc.content), 0o644))

			_, err := Load("")
			require.Error(t, err)
			assert.Equal(t,
				tc.file+": unknown setting(s): "+strings.Join(tc.want, ", "),
				err.Error())
		})
	}
}

func TestLoadPyprojectLeavesOtherToolsAlone(t *testing.T) {
	cfg, err := loadPyproject(t, `
[project]
name = "myproject"
[tool.ruff]
line-length = 88
[[tool.mypy.overrides]]
module = "tests.*"
[tool.portia.scan]
depth = 7
[tool.portia-plugin]
exclude = ["src/"]
`)
	require.NoError(t, err)
	assert.Equal(t, 7, cfg.Scan.Depth)
}

func TestAllowlistCompile(t *testing.T) {
	t.Parallel()

	compiled, err := AllowlistConfig{
		Paths:     []string{`^test/fixtures/`},
		Values:    []string{`^my_test_`, `abc$`},
		Stopwords: []string{"acme"},
	}.Compile()
	require.NoError(t, err)
	require.Len(t, compiled.Paths, 1)
	require.Len(t, compiled.Values, 2)
	assert.True(t, compiled.Paths[0].MatchString("test/fixtures/a.py"))
	assert.True(t, compiled.Values[1].MatchString("xyz_abc"))
	assert.Equal(t, []string{"acme"}, compiled.Stopwords)

	for key, invalid := range map[string]AllowlistConfig{
		"allowlist.paths":     {Paths: []string{"*.test.js"}},
		"allowlist.values":    {Values: []string{"ok", ""}},
		"allowlist.stopwords": {Stopwords: []string{"abc"}},
	} {
		_, err := invalid.Compile()
		require.Error(t, err)
		assert.Contains(t, err.Error(), key)
	}
}

func TestDefaultTemplateValidTOML(t *testing.T) {
	t.Parallel()

	tmpl := DefaultTemplate()
	assert.Contains(t, tmpl, "[rules]")
	assert.Contains(t, tmpl, "[scan]")
	assert.Contains(t, tmpl, "[output]")
	assert.Contains(t, tmpl, "[hibp]")
	assert.Contains(t, tmpl, "[allowlist]")
}

func TestTemplateExamplesAreValid(t *testing.T) {
	reg := rules.NewRegistry()
	rules.RegisterBuiltins(reg)
	commented := regexp.MustCompile(`(?m)^# (\[.+\]|\w+ = .+)$`)

	for file, template := range map[string]string{
		DefaultConfigFile: DefaultTemplate(),
		pyprojectFile:     PyprojectTemplate("myapp"),
	} {
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			t.Setenv("HOME", dir)
			require.NoError(t, os.WriteFile(file,
				[]byte(commented.ReplaceAllString(template, "$1")), 0o644))

			cfg, err := Load("")
			require.NoError(t, err)
			require.NotEmpty(t, cfg.Rules.Disable)
			require.NotEmpty(t, cfg.Rules.Enable)
			for _, id := range slices.Concat(
				cfg.Rules.Disable, cfg.Rules.Enable,
			) {
				assert.True(t, reg.Has(id), id)
			}

			allowlist, err := cfg.Allowlist.Compile()
			require.NoError(t, err)
			assert.NotEmpty(t, allowlist.Paths)
			assert.NotEmpty(t, allowlist.Values)
			assert.NotEmpty(t, allowlist.Stopwords)
		})
	}
}

func TestExampleConfigIsTheTemplate(t *testing.T) {
	t.Parallel()

	example, err := os.ReadFile(
		filepath.Join("..", "..", DefaultConfigFile+".example"),
	)
	require.NoError(t, err)
	assert.Equal(t, DefaultTemplate(), string(example))
}

func TestPyprojectTemplateIncludesName(t *testing.T) {
	t.Parallel()

	tmpl := PyprojectTemplate("myapp")
	assert.Contains(t, tmpl, `name = "myapp"`)
	assert.Contains(t, tmpl, "[tool.portia]")
}

func TestLoadInvalidTOML(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "bad.toml")
	require.NoError(t, os.WriteFile(path, []byte(`[invalid`), 0o644))

	_, err := Load(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), path)
}
