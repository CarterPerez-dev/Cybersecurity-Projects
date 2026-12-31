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
  The browser and nginx wait longer than an answer of the API can take
  The tunnel uses the protocol over which cloudflared logs no addresses
  README.md and learn/, except the challenges, name only settings that exist in
    code, which a comment is not

Connects to:
  config.go - has envKeyMap and the default directory
  config_test.go - has mustLoad()
*/

package config

import (
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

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
	dir := mustLoad(t, noFile, nil).GeoIP.Dir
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
	dir := mustLoad(t, noFile, nil).GeoIP.Dir
	image := readProjectFile(t, "infra/docker/canary.prod.dockerfile")
	owned := submatches(`(?m)^COPY .*--chown=nonroot:nonroot \S+ (\S+)$`, image)
	if !slices.Contains(owned, dir) {
		t.Errorf("a new volume at %s would belong to root", dir)
	}
}

func TestNobodyHangsUpBeforeTheAPIAnswers(t *testing.T) {
	longest := mustLoad(t, shippedFile, nil).Server.RequestTimeout
	for name, pattern := range map[string]string{
		"frontend/src/api/client.ts": `REQUEST_TIMEOUT_MS = (\d+)`,
		"infra/nginx/prod.nginx":     `(?m)^    proxy_read_timeout (\d+)s;`,
		"infra/nginx/dev.nginx":      `(?m)^    proxy_read_timeout (\d+)s;`,
	} {
		t.Run(name, func(t *testing.T) {
			unit := time.Second
			if strings.Contains(pattern, "_MS") {
				unit = time.Millisecond
			}
			limits := submatches(pattern, readProjectFile(t, name))
			if len(limits) != 1 {
				t.Fatalf("got %q, want one limit", limits)
			}
			count, err := strconv.Atoi(limits[0])
			if err != nil {
				t.Fatal(err)
			}
			if waits := time.Duration(count) * unit; waits <= longest {
				t.Errorf("waits %s, but an answer can take %s", waits, longest)
			}
		})
	}
}

func TestTheTunnelLogsNoAddressOfARequest(t *testing.T) {
	var overlay struct {
		Services struct {
			Cloudflared struct {
				Environment []string `yaml:"environment"`
			} `yaml:"cloudflared"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(
		[]byte(readProjectFile(t, "cloudflared.compose.yml")), &overlay,
	); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(
		overlay.Services.Cloudflared.Environment,
		"TUNNEL_TRANSPORT_PROTOCOL=http2",
	) {
		t.Error("over QUIC, its default, cloudflared logs the address of " +
			"every request that fails, with the ID of the manage page")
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
			if !slices.Contains(sources, path.Ext(name)) ||
				strings.Contains(name, "_test.") ||
				strings.Contains(name, ".test.") {
				return nil
			}
			raw, rErr := fs.ReadFile(files, name)
			text.WriteString(withoutComments(string(raw)))
			return rErr
		},
	); err != nil {
		t.Fatal(err)
	}
	return text.String()
}

func withoutComments(source string) string {
	return regexp.MustCompile(
		`(?ms)^\s*/\*.*?\*/|(?:^|\s)(?://|#).*?$`,
	).ReplaceAllString(source, "")
}

func TestACommentDoesNotMakeASettingExist(t *testing.T) {
	for source, isCode := range map[string]bool{
		"/*\nmain.go\n\nReads PUBLIC_BASE_URL\n*/": false,
		"// main.ts\n// PUBLIC_BASE_URL":           false,
		"services:\n  # PUBLIC_BASE_URL":           false,
		"#PUBLIC_BASE_URL=x":                       false,
		"port: 1 # PUBLIC_BASE_URL":                false,
		"get(1) // PUBLIC_BASE_URL":                false,

		"/*\nmain.go\n*/\nget(\"PUBLIC_BASE_URL\")":        true,
		"r.Handle(\"/k/*\")\nget(\"PUBLIC_BASE_URL\")/**/": true,
		"- API=http://${PUBLIC_BASE_URL}":                  true,
		"PUBLIC_BASE_URL=https://x":                        true,
	} {
		if strings.Contains(
			withoutComments(source), "PUBLIC_BASE_URL",
		) != isCode {
			t.Errorf("wrong for %q", source)
		}
	}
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
