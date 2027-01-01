/*
©AngelaMos | 2026
deployment_test.go

Tests that the Compose files, the image and the docs fit the settings

They read files from the whole project. In the dev container, which has only
backend/, they are skipped.

Tests:
  Every setting in .env.example is used by a Compose file
  The Compose files pass the backend only variables that it reads
  The directory of the GeoIP databases is a volume, and nonroot can write to it
  README.md and learn/, except the challenges, name only settings that exist

Connects to:
  config.go - has envKeyMap and the default directory
  config_test.go - has withDefaults()
*/

package config

import (
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func projectFiles(t *testing.T) fs.FS {
	t.Helper()
	files := os.DirFS("../../..")
	if _, err := fs.Stat(files, "backend"); err != nil {
		t.Skip("the dev container holds backend/ and nothing around it")
	}
	return files
}

func readProjectFile(t *testing.T, name string) string {
	t.Helper()
	raw, err := fs.ReadFile(projectFiles(t), name)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func submatches(pattern, text string) []string {
	found := []string{}
	for _, m := range regexp.MustCompile(pattern).
		FindAllStringSubmatch(text, -1) {
		found = append(found, m[1])
	}
	return found
}

func TestEverySettingInTheExampleIsUsed(t *testing.T) {
	const composeReference = `\$\{([A-Z0-9_]+)`
	used := []string{}
	for _, name := range []string{
		"compose.yml", "compose.override.yml", "cloudflared.compose.yml",
	} {
		used = append(
			used,
			submatches(composeReference, readProjectFile(t, name))...,
		)
	}

	example := submatches(
		`(?m)^([A-Z0-9_]+)=`, readProjectFile(t, ".env.example"),
	)
	if len(example) == 0 {
		t.Fatal(".env.example sets nothing")
	}
	for _, setting := range example {
		if !slices.Contains(used, setting) {
			t.Errorf("setting %s in .env has no effect", setting)
		}
	}
}

func TestComposePassesOnlySettingsTheBackendReads(t *testing.T) {
	for _, name := range []string{"compose.yml", "dev.compose.yml"} {
		t.Run(name, func(t *testing.T) {
			var stack struct {
				Services struct {
					Canary struct {
						Environment []string `yaml:"environment"`
					} `yaml:"canary"`
				} `yaml:"services"`
			}
			if err := yaml.Unmarshal(
				[]byte(readProjectFile(t, name)), &stack,
			); err != nil {
				t.Fatal(err)
			}
			passed := stack.Services.Canary.Environment
			if len(passed) == 0 {
				t.Fatal("the backend gets no environment")
			}
			for _, entry := range passed {
				setting, _, _ := strings.Cut(entry, "=")
				if envKeyReplacer(setting) == "" {
					t.Errorf("the backend does not read %s", setting)
				}
			}
		})
	}
}

func TestBackendStoresGeoIPDatabasesOnAVolume(t *testing.T) {
	dir := withDefaults(t, nil).GeoIP.Dir
	for _, name := range []string{"compose.yml", "dev.compose.yml"} {
		t.Run(name, func(t *testing.T) {
			var stack struct {
				Services struct {
					Canary struct {
						Volumes []string `yaml:"volumes"`
					} `yaml:"canary"`
				} `yaml:"services"`
				Volumes map[string]any `yaml:"volumes"`
			}
			if err := yaml.Unmarshal(
				[]byte(readProjectFile(t, name)), &stack,
			); err != nil {
				t.Fatal(err)
			}
			mounts := stack.Services.Canary.Volumes
			if !slices.ContainsFunc(mounts, func(mount string) bool {
				volume, target, _ := strings.Cut(mount, ":")
				_, declared := stack.Volumes[volume]
				return declared && target == dir
			}) {
				t.Errorf("no writable volume at %s: %q", dir, mounts)
			}
		})
	}
}

func TestProductionImageLetsTheBackendWriteItsGeoIPDirectory(t *testing.T) {
	dir := withDefaults(t, nil).GeoIP.Dir
	image := readProjectFile(t, "infra/docker/canary.prod.dockerfile")
	owned := submatches(`(?m)^COPY .*--chown=nonroot:nonroot \S+ (\S+)$`, image)
	if !slices.Contains(owned, dir) {
		t.Errorf("a new volume at %s would belong to root", dir)
	}
}

func sourceText(t *testing.T) string {
	t.Helper()
	notSource := []string{
		"node_modules", "dist", "data", "tmp", "docs", "learn",
	}
	sources := []string{
		".go", ".ts", ".tsx", ".yml", ".sh", ".example", ".dockerfile",
	}
	files := projectFiles(t)
	var text strings.Builder
	if err := fs.WalkDir(
		files,
		".",
		func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() {
				if slices.Contains(notSource, entry.Name()) {
					return fs.SkipDir
				}
				return nil
			}
			if !slices.Contains(sources, path.Ext(name)) {
				return nil
			}
			raw, rErr := fs.ReadFile(files, name)
			text.Write(raw)
			return rErr
		},
	); err != nil {
		t.Fatal(err)
	}
	return text.String()
}

func TestDocsNameOnlySettingsThatExist(t *testing.T) {
	const quotedSetting = "`([A-Z][A-Z0-9]*(?:_+[A-Z0-9]+)+)(?:=[^`]*)?`"
	known := submatches(
		`([A-Z][A-Z0-9]*(?:_+[A-Z0-9]+)+)`, sourceText(t),
	)
	for _, name := range []string{
		"README.md",
		"learn/00-OVERVIEW.md",
		"learn/01-CONCEPTS.md",
		"learn/02-ARCHITECTURE.md",
		"learn/03-IMPLEMENTATION.md",
	} {
		t.Run(name, func(t *testing.T) {
			for _, setting := range submatches(
				quotedSetting, readProjectFile(t, name),
			) {
				if !slices.Contains(known, setting) {
					t.Errorf("nothing reads %s", setting)
				}
			}
		})
	}
}
