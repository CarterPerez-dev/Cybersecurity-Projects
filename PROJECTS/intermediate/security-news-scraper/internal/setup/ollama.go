// ©AngelaMos | 2026
// ollama.go

package setup

import (
	"cmp"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

//go:embed ollama.compose.yml
var ComposeYAML []byte

const (
	composeFileName = "ollama.compose.yml"
	composePerm     = 0o644
	envHostPort     = "OLLAMA_HOST_PORT"
	defaultHostPort = "39847"
	versionPath     = "/api/version"
	apiV1Suffix     = "/v1"
)

var nativeURL = "http://localhost:11434"

func composeURL() string {
	return "http://localhost:" + cmp.Or(os.Getenv(envHostPort), defaultHostPort)
}

func DetectOllama(client *http.Client) string {
	for _, base := range []string{composeURL(), nativeURL} {
		resp, err := client.Get(base + versionPath)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return base
		}
	}
	return ""
}

func WriteCompose(dir string) (path string, created bool, err error) {
	path = filepath.Join(dir, composeFileName)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, composePerm)
	if errors.Is(err, os.ErrExist) {
		return path, false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("setup: write compose: %w", err)
	}
	_, err = f.Write(ComposeYAML)
	if err = errors.Join(err, f.Close()); err != nil {
		return "", false, fmt.Errorf("setup: write compose: %w", errors.Join(err, os.Remove(path)))
	}
	return path, true, nil
}

func HasBinary(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func OllamaReachable(baseURL string) bool {
	base := strings.TrimSuffix(baseURL, apiV1Suffix)
	client := &http.Client{Timeout: detectTimeout}
	resp, err := client.Get(base + versionPath)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
