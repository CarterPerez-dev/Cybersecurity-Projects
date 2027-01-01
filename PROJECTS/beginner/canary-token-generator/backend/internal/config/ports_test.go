/*
©AngelaMos | 2026
ports_test.go

Tests for scripts/randomize-ports.sh, which runs on a copy of the files here

Bash draws the same numbers after the same seed. So the test looks for a seed
that leads the script to a port of the stack. The first run is without that port
in the files, to see that the seed is right.

Tests:
  A port that the stack uses for something else is not taken
  The new ports are in the settings, the Compose files and the base URLs

Connects to:
  randomize-ports.sh - the code under test
  deployment_test.go - has readProjectFile() and submatches()
*/

package config

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	portScript = "scripts/randomize-ports.sh"

	lowestRandomPort = 30_000
	portsPerDraw     = 10_000
	drawsPerRun      = 3
)

func runBash(t *testing.T, program string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-s")
	cmd.Stdin = strings.NewReader(program)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func seedThatDraws(t *testing.T, port int) string {
	t.Helper()
	return runBash(t, fmt.Sprintf(`
		for ((seed = 1; ; seed++)); do
			RANDOM=$seed
			for ((draw = 0; draw < %d; draw++)); do : "$RANDOM"; done
			((RANDOM %% %d == %d)) && break
		done
		echo "$seed"`,
		(port-lowestRandomPort)/portsPerDraw, portsPerDraw, port%portsPerDraw,
	))
}

func stackFiles(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{
		".env": "NGINX_HOST_PORT=22784\n" +
			"PUBLIC_BASE_URL=http://localhost:22784\n",
		".env.development": "NGINX_HOST_PORT=58495\n" +
			"FRONTEND_HOST_PORT=15723\n" +
			"PUBLIC_BASE_URL=http://localhost:58495\n",
	}
	for _, name := range []string{
		"compose.yml", "compose.override.yml", "dev.compose.yml",
		"cloudflared.compose.yml", portScript,
	} {
		files[name] = readProjectFile(t, name)
	}
	return files
}

func afterRandomizing(
	t *testing.T,
	files map[string]string,
	seed string,
) map[string]string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runBash(t, fmt.Sprintf(
		"RANDOM=%s; source %q", seed, filepath.Join(dir, portScript),
	))
	changed := map[string]string{}
	for name := range files {
		raw, err := fs.ReadFile(os.DirFS(dir), name)
		if err != nil {
			t.Fatal(err)
		}
		changed[name] = string(raw)
	}
	return changed
}

func drawnPorts(files map[string]string) []string {
	const drawn = `(?m)^(?:NGINX|FRONTEND)_HOST_PORT=(\d+)$`
	return append(
		submatches(drawn, files[".env"]),
		submatches(drawn, files[".env.development"])...,
	)
}

func portsInUse(files map[string]string) []int {
	ports := []int{}
	for _, name := range []string{"compose.yml", "dev.compose.yml"} {
		for _, setting := range regexp.MustCompile(
			`\$\{([A-Z_]+):-(\d+)\}:\d+"`,
		).FindAllStringSubmatch(files[name], -1) {
			port, err := strconv.Atoi(setting[2])
			if err != nil || port < lowestRandomPort ||
				port >= lowestRandomPort+drawsPerRun*portsPerDraw ||
				setting[1] == "NGINX_HOST_PORT" ||
				setting[1] == "FRONTEND_HOST_PORT" {
				continue
			}
			ports = append(ports, port)
		}
	}
	return ports
}

func TestRandomPorts_MissTheOthersOfTheStack(t *testing.T) {
	files := stackFiles(t)
	inUse := portsInUse(files)
	if len(inUse) == 0 {
		t.Fatal("no port of the stack is in the range that is drawn from")
	}
	for _, port := range inUse {
		number := strconv.Itoa(port)
		t.Run(number, func(t *testing.T) {
			seed := seedThatDraws(t, port)
			withoutIt := map[string]string{}
			for name, text := range files {
				withoutIt[name] = strings.ReplaceAll(text, number, "0")
			}

			free := drawnPorts(afterRandomizing(t, withoutIt, seed))
			taken := drawnPorts(afterRandomizing(t, files, seed))

			if !slices.Contains(free, number) {
				t.Fatalf("seed %s leads to %q, not %s", seed, free, number)
			}
			if len(taken) != drawsPerRun || slices.Contains(taken, number) {
				t.Errorf("got %q, but the stack uses %s already", taken, number)
			}
		})
	}
}

func TestRandomPorts_ReachEveryFile(t *testing.T) {
	files := afterRandomizing(t, stackFiles(t), "1")
	ports := drawnPorts(files)
	if len(ports) != drawsPerRun {
		t.Fatalf("got %q", ports)
	}
	prodNginx, devNginx, devFrontend := ports[0], ports[1], ports[2]
	for _, want := range []struct{ name, text string }{
		{".env", "\nPUBLIC_BASE_URL=http://localhost:" + prodNginx + "\n"},
		{".env.development", "\nPUBLIC_BASE_URL=http://localhost:" + devNginx},
		{"compose.override.yml", "${NGINX_HOST_PORT:-" + prodNginx + "}:80"},
		{"dev.compose.yml", "${NGINX_HOST_PORT:-" + devNginx + "}:80"},
		{"dev.compose.yml", "${FRONTEND_HOST_PORT:-" + devFrontend + "}:5173"},
	} {
		if !strings.Contains(files[want.name], want.text) {
			t.Errorf("%s has no %q", want.name, want.text)
		}
	}
}
