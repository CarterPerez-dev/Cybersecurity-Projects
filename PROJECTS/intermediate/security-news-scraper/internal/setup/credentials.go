/*
©AngelaMos | 2026
credentials.go

Reads and writes the file in which the AI wizard saves its answers

Load exports a saved API key unless the shell already has that variable. The
provider and the Ollama address are returned instead, because the config file
may overrule them. Only names like NADEZHDA_* and *_API_KEY are accepted, so a
tampered file cannot set LD_PRELOAD. A secret with another kind of name, such as
GITHUB_TOKEN, is not recognized as one and stays in NonSecretEnviron.

Key exports:
  Load, Saved - What the wizard saved and the shell does not override
  Save - Adds or replaces values in the file, which only its owner can read
  NonSecretEnviron - The environment without the names that Load accepts

Connects to:
  root.go, ideate.go - call Load
  wizard.go - calls Save
  browser.go - starts the browser with NonSecretEnviron
  paths.go - has the path and the file modes
*/

package setup

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

const (
	EnvProvider = "NADEZHDA_AI_PROVIDER"
	EnvQwenURL  = "NADEZHDA_QWEN_BASE_URL"

	commentMark = "#"
	kvSeparator = "="

	credentialKeyPrefix = "NADEZHDA_"
	credentialKeySuffix = "_API_KEY"
	tmpSuffix           = ".tmp"

	credentialsHeader = "# ©AngelaMos | 2026\n# nadezhda credentials — auto-managed by `nadezhda ai`; keep private, do not commit\n\n"
)

type Saved struct {
	Provider string
	QwenURL  string
}

func Load() (Saved, error) {
	path, err := CredentialsPath()
	if err != nil {
		return Saved{}, nil
	}
	kv, err := readCredentials(path)
	if err != nil {
		return Saved{}, err
	}
	var saved Saved
	for k, v := range kv {
		if _, exported := os.LookupEnv(k); exported || !allowedKey(k) {
			continue
		}
		switch k {
		case EnvProvider:
			saved.Provider = v
		case EnvQwenURL:
			saved.QwenURL = v
		default:
			if err := os.Setenv(k, v); err != nil {
				return Saved{}, fmt.Errorf("setup: set %s: %w", k, err)
			}
		}
	}
	return saved, nil
}

func allowedKey(k string) bool {
	return strings.HasPrefix(k, credentialKeyPrefix) || strings.HasSuffix(k, credentialKeySuffix)
}

func NonSecretEnviron() []string {
	env := os.Environ()
	out := make([]string, 0, len(env))
	for _, e := range env {
		if k, _, ok := strings.Cut(e, kvSeparator); ok && allowedKey(k) {
			continue
		}
		out = append(out, e)
	}
	return out
}

func Save(updates map[string]string) error {
	path, err := CredentialsPath()
	if err != nil {
		return err
	}
	dir, err := ConfigDir()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return fmt.Errorf("setup: create config dir: %w", err)
	}
	kv, err := readCredentials(path)
	if err != nil {
		return err
	}
	for k, v := range updates {
		kv[k] = v
	}
	return writeCredentials(path, kv)
}

func readCredentials(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return map[string]string{}, nil
		}
		return nil, fmt.Errorf("setup: read credentials: %w", err)
	}
	defer f.Close()

	kv := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, commentMark) {
			continue
		}
		k, v, ok := strings.Cut(line, kvSeparator)
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		if key == "" {
			continue
		}
		kv[key] = strings.TrimSpace(v)
	}
	return kv, sc.Err()
}

func writeCredentials(path string, kv map[string]string) error {
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	b.WriteString(credentialsHeader)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, kv[k])
	}

	tmp := path + tmpSuffix
	if err := os.WriteFile(tmp, []byte(b.String()), filePerm); err != nil {
		return errors.Join(fmt.Errorf("setup: write credentials: %w", err), removeIfPresent(tmp))
	}
	if err := os.Chmod(tmp, filePerm); err != nil {
		return errors.Join(fmt.Errorf("setup: secure credentials: %w", err), removeIfPresent(tmp))
	}
	if err := os.Rename(tmp, path); err != nil {
		return errors.Join(fmt.Errorf("setup: replace credentials: %w", err), removeIfPresent(tmp))
	}
	return nil
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("setup: %s still holds credentials, delete it: %w", path, err)
	}
	return nil
}
