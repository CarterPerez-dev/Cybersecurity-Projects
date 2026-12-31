/*
©AngelaMos | 2026
ollama_test.go

Tests for finding Ollama, and for the compose file that starts it

runningOllama stands in for Ollama on a free port, and setPorts tells
DetectOllama where to look. closedPort is a port where nothing listens.

Tests:
  DetectOllama prefers the container over a normal installation
  The default port is the same here, in config.go, and in the compose file
  WriteCompose writes the embedded file unchanged

Connects to:
  ollama.go, ollama.compose.yml - the code under test
  config.go - has the default address of the local model
  wizard_test.go - uses runningOllama, setPorts, and closedPort as well
*/

package setup

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CarterPerez-dev/nadezhda/internal/config"
)

const closedPort = "1"

func runningOllama(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != versionPath {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

func setPorts(t *testing.T, compose, native string) {
	t.Helper()
	t.Setenv("OLLAMA_HOST_PORT", compose)
	previous := nativeURL
	nativeURL = "http://localhost:" + native
	t.Cleanup(func() { nativeURL = previous })
}

func TestDetectOllama(t *testing.T) {
	client := &http.Client{Timeout: 2 * time.Second}
	container, native := runningOllama(t), runningOllama(t)
	for _, tc := range []struct{ name, compose, native, want string }{
		{"container on the port of OLLAMA_HOST_PORT", container, closedPort, "http://localhost:" + container},
		{"native installation", closedPort, native, "http://localhost:" + native},
		{"container and native installation", container, native, "http://localhost:" + container},
		{"nothing is running", closedPort, closedPort, ""},
	} {
		setPorts(t, tc.compose, tc.native)
		if got := DetectOllama(client); got != tc.want {
			t.Errorf("%s: DetectOllama = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestDefaultPortIsTheSameEverywhere(t *testing.T) {
	t.Setenv("OLLAMA_HOST_PORT", "")
	if got, want := composeURL()+apiV1Suffix, config.Default().AI.Qwen.BaseURL; got != want {
		t.Errorf("the wizard saves %q and the default config has %q", got, want)
	}
	if want := "127.0.0.1:${OLLAMA_HOST_PORT:-" + defaultHostPort + "}:11434"; !strings.Contains(string(ComposeYAML), want) {
		t.Errorf("the compose file does not publish %q", want)
	}
}

func TestWriteComposeMatchesEmbed(t *testing.T) {
	yaml := string(ComposeYAML)
	if len(yaml) == 0 || !strings.Contains(yaml, "nadezhda-ollama") || !strings.Contains(yaml, "qwen2.5:7b") {
		t.Fatal("embedded compose is empty or missing expected content")
	}

	dir := t.TempDir()
	path, created, err := WriteCompose(dir)
	if err != nil || !created {
		t.Fatalf("WriteCompose: created = %v, %v", created, err)
	}
	if path != filepath.Join(dir, composeFileName) {
		t.Errorf("path = %q", path)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != yaml {
		t.Error("written compose differs from embedded content")
	}
}
