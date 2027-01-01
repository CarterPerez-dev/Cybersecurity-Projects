/*
©AngelaMos | 2026
wizard_test.go

Tests for the setup wizard, with prepared answers and its output in a buffer

installOnly puts stubs on an otherwise empty PATH, so a test decides whether
Docker or Ollama is installed.

Tests:
  The wizard reads one key and nothing after it, saves it, and never prints it
  It saves the address where Ollama runs, or will run once it is started
  A compose file that the user changed is kept
  An unknown choice is an error
  readLine accepts both line endings, and a last line without one

Connects to:
  wizard.go - the code under test
  ollama_test.go - has runningOllama, setPorts, and closedPort
  credentials.go - readCredentials shows what was saved
*/

package setup

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWizardAPIProvider(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	const unread = "the wizard needs one key and nothing else\n"
	var out bytes.Buffer
	in := strings.NewReader("2\nsk-test-key\n" + unread)

	if err := Run(in, &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	path, _ := CredentialsPath()
	kv, _ := readCredentials(path)
	if len(kv) != 2 || kv[EnvProvider] != ProviderOpenAI || kv["OPENAI_API_KEY"] != "sk-test-key" {
		t.Errorf("saved = %v, want only openai and its key", kv)
	}
	if left, _ := io.ReadAll(in); string(left) != unread {
		t.Errorf("the wizard asked for more than the key:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "OpenAI is ready") {
		t.Errorf("output missing confirmation:\n%s", out.String())
	}
	if strings.Contains(out.String(), "sk-test-key") {
		t.Error("wizard echoed the API key to its output")
	}
}

func installOnly(t *testing.T, commands ...string) {
	t.Helper()
	bin := t.TempDir()
	for _, name := range commands {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
}

func chooseOllama(t *testing.T) (savedURL, output string) {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var out bytes.Buffer
	if err := Run(strings.NewReader("4\n"), &out); err != nil {
		t.Fatalf("Run: %v", err)
	}
	path, _ := CredentialsPath()
	kv, _ := readCredentials(path)
	if kv[EnvProvider] != ProviderQwen {
		t.Errorf("saved = %v, want qwen", kv)
	}
	return kv[EnvQwenURL], out.String()
}

func TestWizardSavesThePortOfOllama(t *testing.T) {
	const otherClosedPort = "2"
	container, native := runningOllama(t), runningOllama(t)
	for _, tc := range []struct {
		name, compose, native string
		installed             []string
		wantPort, wantOutput  string
	}{
		{"container is running", container, closedPort, nil, container, "Found a running Ollama"},
		{"native installation is running", closedPort, native, nil, native, "Found a running Ollama"},
		{"container is not started yet", closedPort, otherClosedPort, []string{"docker"}, closedPort, "docker compose -f"},
		{"native installation is not started yet", closedPort, otherClosedPort, []string{"ollama"}, otherClosedPort, "ollama serve"},
		{"nothing is installed", closedPort, otherClosedPort, nil, closedPort, "OLLAMA_HOST_PORT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			installOnly(t, tc.installed...)
			setPorts(t, tc.compose, tc.native)
			saved, out := chooseOllama(t)
			if want := "http://localhost:" + tc.wantPort + "/v1"; saved != want {
				t.Errorf("saved %q, want %q\n%s", saved, want, out)
			}
			if !strings.Contains(out, tc.wantOutput) {
				t.Errorf("the output does not have %q:\n%s", tc.wantOutput, out)
			}
		})
	}
}

func TestWizardKeepsAnExistingComposeFile(t *testing.T) {
	const edited = "name: my-ollama-with-a-gpu\n"
	t.Chdir(t.TempDir())
	installOnly(t, "docker")
	setPorts(t, closedPort, closedPort)
	if err := os.WriteFile(composeFileName, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	_, out := chooseOllama(t)
	if got, err := os.ReadFile(composeFileName); err != nil || string(got) != edited {
		t.Errorf("the edited file now has %q (%v)", got, err)
	}
	if strings.Contains(out, "Wrote") || !strings.Contains(out, "docker compose -f") {
		t.Errorf("the output must say how to start the existing file and not claim to have written it:\n%s", out)
	}
}

func TestWizardInvalidChoice(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	if err := Run(strings.NewReader("9\n"), &bytes.Buffer{}); err == nil {
		t.Error("invalid choice should error")
	}
}

func TestReadLine(t *testing.T) {
	cases := map[string]string{
		"hello\n":    "hello",
		"trim  \r\n": "trim",
		"noeol":      "noeol",
		"\n":         "",
	}
	for in, want := range cases {
		if got := readLine(strings.NewReader(in)); got != want {
			t.Errorf("readLine(%q) = %q, want %q", in, got, want)
		}
	}
}
