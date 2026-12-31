/*
©AngelaMos | 2026
config.go

TOML configuration loader with pyproject.toml fallback

Loads scanner settings from .portia.toml, a .portia/config.toml directory
file, or a global ~/.config/portia/config.toml. If none exist, falls back to
a [tool.portia] section in pyproject.toml. The file is decoded over the
defaults for MaxFileSize and output format, so any key can be set on its own.
A file that does not parse is an error that names the file, and so are a
setting that does not exist and an explicit path that does not exist. A search
that finds nothing returns the defaults.

apply() writes the settings out again and decodes that. go-toml reports unknown
keys without the name of the inline table they are in, so portia = { x = 1 } in
a pyproject.toml would look like a setting of another tool. Marshal writes
every table in full.

Key exports:
  Config - top-level struct with rules, scan, output, hibp, and allowlist sections
  Load - loads config from an explicit path or auto-discovers it
  DefaultTemplate - returns a starter .portia.toml file
  PyprojectTemplate - returns a pyproject.toml stub with [tool.portia] section

Connects to:
  cli/root.go - calls Load() for the commands that use a config
  cli/scan.go - calls AllowlistConfig.Compile()
  cli/init.go - calls DefaultTemplate() and PyprojectTemplate()
*/

package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const (
	DefaultConfigFile = ".portia.toml"
	pyprojectFile     = "pyproject.toml"
)

type Config struct {
	Rules     RulesConfig     `toml:"rules"`
	Scan      ScanConfig      `toml:"scan"`
	Output    OutputConfig    `toml:"output"`
	HIBP      HIBPConfig      `toml:"hibp"`
	Allowlist AllowlistConfig `toml:"allowlist"`
}

type RulesConfig struct {
	Disable []string `toml:"disable"`
	Enable  []string `toml:"enable"`
}

type ScanConfig struct {
	MaxFileSize int64    `toml:"max_file_size"`
	Excludes    []string `toml:"excludes"`
	Depth       int      `toml:"depth"`
	Since       string   `toml:"since"`
}

type OutputConfig struct {
	Format  string `toml:"format"`
	Verbose bool   `toml:"verbose"`
	NoColor bool   `toml:"no_color"`
}

type HIBPConfig struct {
	Enabled bool `toml:"enabled"`
}

type AllowlistConfig struct {
	Paths     []string `toml:"paths"`
	Values    []string `toml:"values"`
	Stopwords []string `toml:"stopwords"`
}

func (a AllowlistConfig) Compile() (types.Allowlist, error) {
	paths, err := compilePatterns("paths", a.Paths)
	if err != nil {
		return types.Allowlist{}, err
	}
	values, err := compilePatterns("values", a.Values)
	if err != nil {
		return types.Allowlist{}, err
	}
	for _, word := range a.Stopwords {
		if len(word) < types.MinStopwordLength {
			return types.Allowlist{}, fmt.Errorf(
				"allowlist.stopwords: %q has fewer than %d characters",
				word, types.MinStopwordLength,
			)
		}
	}

	return types.Allowlist{
		Paths:     paths,
		Values:    values,
		Stopwords: a.Stopwords,
	}, nil
}

func compilePatterns(
	key string, patterns []string,
) ([]*regexp.Regexp, error) {
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, pattern := range patterns {
		if pattern == "" {
			return nil, fmt.Errorf(
				"allowlist.%s: an empty pattern would match everything",
				key,
			)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("allowlist.%s: %q: %w", key, pattern, err)
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

func Load(path string) (*Config, error) {
	cfg := &Config{
		Scan: ScanConfig{
			MaxFileSize: 1 << 20,
		},
		Output: OutputConfig{
			Format: "terminal",
		},
	}

	discover := path == ""
	if discover {
		path = findConfig()
	}

	data, err := os.ReadFile(path) //nolint:gosec
	if discover && errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return nil, err
	}

	var settings map[string]any
	if filepath.Base(path) == pyprojectFile {
		var wrapper pyprojectWrapper
		err = toml.Unmarshal(data, &wrapper)
		settings = wrapper.Tool.Portia
	} else {
		err = toml.Unmarshal(data, &settings)
	}
	if err == nil {
		err = cfg.apply(settings)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	return cfg, nil
}

type pyprojectWrapper struct {
	Tool struct {
		Portia map[string]any `toml:"portia"`
	} `toml:"tool"`
}

func (c *Config) apply(settings map[string]any) error {
	data, err := toml.Marshal(settings)
	if err != nil {
		return err
	}
	err = toml.NewDecoder(bytes.NewReader(data)).
		DisallowUnknownFields().Decode(c)

	var unknown *toml.StrictMissingError
	if !errors.As(err, &unknown) {
		return err
	}
	keys := make([]string, len(unknown.Errors))
	for i := range unknown.Errors {
		keys[i] = strings.Join(unknown.Errors[i].Key(), ".")
	}
	return fmt.Errorf("unknown setting(s): %s", strings.Join(keys, ", "))
}

func findConfig() string {
	candidates := []string{
		DefaultConfigFile,
		filepath.Join(".portia", "config.toml"),
	}

	for _, c := range candidates {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}

	home, err := os.UserHomeDir()
	if err == nil {
		global := filepath.Join(home, ".config", "portia", "config.toml")
		if _, err := os.Stat(global); err == nil {
			return global
		}
	}

	return pyprojectFile
}

func PyprojectTemplate(name string) string {
	return fmt.Sprintf(`[project]
name = "%s"
version = "0.1.0"
description = ""
requires-python = ">=3.13"
dependencies = []

[tool.portia]
# "portia config rules" lists the rule IDs. With enable, no other rule runs.
# [tool.portia.rules]
# disable = ["generic-password", "high-entropy-string"]
# enable = ["aws-access-key-id"]

# [tool.portia.scan]
# max_file_size = 1048576
# excludes = ["*.test.js", "fixtures/"]

# [tool.portia.output]
# format = "terminal"
# verbose = false
# no_color = false

# [tool.portia.hibp]
# enabled = false

# paths and values are regular expressions that may match anywhere in the path
# or the secret. stopwords are plain words of at least 4 characters.
# [tool.portia.allowlist]
# paths = ["^test/fixtures/"]
# values = ["my_test_value"]
# stopwords = ["mycompany"]
`, name)
}

func DefaultTemplate() string {
	return `# ©AngelaMos | 2026
# .portia.toml

# "portia config rules" lists the rule IDs. With enable, no other rule runs.
[rules]
# disable = ["generic-password", "high-entropy-string"]
# enable = ["aws-access-key-id"]

[scan]
max_file_size = 1048576
# excludes = ["*.test.js", "fixtures/"]
# depth = 0
# since = ""

[output]
format = "terminal"
verbose = false
no_color = false

[hibp]
enabled = false

# paths and values are regular expressions that may match anywhere in the path
# or the secret. stopwords are plain words of at least 4 characters.
[allowlist]
# paths = ["^test/fixtures/"]
# values = ["my_test_value"]
# stopwords = ["mycompany"]
`
}
