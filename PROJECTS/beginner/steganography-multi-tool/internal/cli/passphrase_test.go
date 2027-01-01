/*
©AngelaMos | 2026
passphrase_test.go

Tests for what a passphrase, or the lack of one, means to hide and reveal

Tests:
  hide writes no file if a key was asked for and is missing or empty
  --cipher alone leads to the prompt, but an unknown cipher is refused before it
  reveal -k refuses a payload that is not encrypted, also with --json or -o
  With CRYPHA_PASSPHRASE that payload is revealed, with a warning on stderr
  All three entries at the prompt are tried, and a blank one counts

Connects to:
  passphrase.go, hide.go, reveal.go - the code under test
  cli_test.go - has run(), makePNGCover() and the secret
  interactive_test.go - has stubTerminal()
*/

package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/CarterPerez-dev/crypha/internal/config"
	"github.com/CarterPerez-dev/crypha/internal/payload"
)

func hideArgs(t *testing.T, stego string, extra ...string) []string {
	t.Helper()
	cover := makePNGCover(t, filepath.Dir(stego))
	return append([]string{"hide", "--format", "image", "-i", cover, "-o", stego, "-m", secret}, extra...)
}

func hidden(t *testing.T, extra ...string) string {
	t.Helper()
	stego := filepath.Join(t.TempDir(), "stego.png")
	if _, _, err := run(t, "", hideArgs(t, stego, extra...)...); err != nil {
		t.Fatalf("hide %q: %v", extra, err)
	}
	return stego
}

func TestHideWritesNothingWhenTheRequestedKeyIsMissing(t *testing.T) {
	cases := []struct {
		name     string
		exported string
		terminal bool
		entries  []string
		args     []string
		want     error
	}{
		{"empty -k", "", false, nil, []string{"-k", ""}, payload.ErrEmptyPassphrase},
		{"empty -k with an exported key", "exported", false, nil, []string{"-k", ""}, payload.ErrEmptyPassphrase},
		{"empty -k with --encrypt on a terminal", "", true, []string{"pw", "pw"}, []string{"--encrypt", "-k", ""}, payload.ErrEmptyPassphrase},
		{"blank entries at the prompt", "", true, []string{"", ""}, []string{"--encrypt"}, payload.ErrEmptyPassphrase},
		{"--cipher without a key", "", false, nil, []string{"--cipher", "aes256gcm"}, errPassphraseNonInteractive},
		{"--strength without a key", "", false, nil, []string{"--strength", "high"}, errPassphraseNonInteractive},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(config.EnvPassphrase, tc.exported)
			stubTerminal(t, tc.terminal, tc.entries...)
			stego := filepath.Join(t.TempDir(), "stego.png")
			if _, _, err := run(t, "", hideArgs(t, stego, tc.args...)...); !errors.Is(err, tc.want) {
				t.Errorf("hide = %v, want %v", err, tc.want)
			}
			if _, err := os.Stat(stego); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("a stego file exists after the refusal: stat = %v", err)
			}
		})
	}
}

func TestNamingACipherAsksForThePassphrase(t *testing.T) {
	prompts := stubTerminal(t, true, "prompted", "prompted")
	stego := hidden(t, "--cipher", "aes256gcm")
	if *prompts != 2 {
		t.Errorf("hide prompted %d times, want the passphrase and its confirmation", *prompts)
	}
	if out, _, err := run(t, "", "reveal", stego, "-k", "prompted"); err != nil || out != secret {
		t.Errorf("reveal = %q, %v", out, err)
	}
}

func TestInvalidCipherIsReportedBeforeThePrompt(t *testing.T) {
	prompts := stubTerminal(t, true, "prompted", "prompted")
	stego := filepath.Join(t.TempDir(), "stego.png")
	if _, _, err := run(t, "", hideArgs(t, stego, "--cipher", "des")...); !errors.Is(err, errUnknownCipher) {
		t.Errorf("hide = %v, want errUnknownCipher", err)
	}
	if *prompts != 0 {
		t.Errorf("hide prompted %d times before it rejected the cipher", *prompts)
	}
}

func TestRevealRefusesAnEmptyKey(t *testing.T) {
	for _, stego := range []string{hidden(t), hidden(t, "-k", "pw")} {
		if out, _, err := run(t, "", "reveal", stego, "-k", ""); !errors.Is(err, payload.ErrEmptyPassphrase) || out != "" {
			t.Errorf("reveal -k '' = %q, %v, want ErrEmptyPassphrase", out, err)
		}
	}
}

func TestRevealWithAKeyRefusesAnUnencryptedPayload(t *testing.T) {
	stego := hidden(t)
	written := filepath.Join(t.TempDir(), "revealed.txt")
	for _, extra := range [][]string{nil, {"--json"}, {"-o", written}} {
		args := append([]string{"reveal", stego, "-k", "shared key"}, extra...)
		if out, _, err := run(t, "", args...); !errors.Is(err, errNotEncrypted) || out != "" {
			t.Errorf("%q = %q, %v, want errNotEncrypted", args, out, err)
		}
	}
	if _, err := os.Stat(written); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused payload was written: stat = %v", err)
	}
}

func TestRevealWithAnExportedKeyWarnsAboutAnUnencryptedPayload(t *testing.T) {
	plain, sealed := hidden(t), hidden(t, "-k", "shared key")
	t.Setenv(config.EnvPassphrase, "shared key")

	out, stderr, err := run(t, "", "reveal", plain)
	if err != nil || out != secret {
		t.Fatalf("an exported key must not block an unencrypted payload: %q, %v", out, err)
	}
	if !strings.Contains(stderr, "not encrypted") {
		t.Errorf("stderr does not say that the payload was not encrypted: %q", stderr)
	}

	out, stderr, err = run(t, "", "reveal", plain, "--json")
	if err != nil || !json.Valid([]byte(out)) || !strings.Contains(stderr, "not encrypted") {
		t.Errorf("reveal --json = %q, %v, stderr %q, want JSON and the warning", out, err, stderr)
	}

	out, stderr, err = run(t, "", "reveal", sealed)
	if err != nil || out != secret || strings.Contains(stderr, "not encrypted") {
		t.Errorf("reveal of an encrypted payload = %q, %v, stderr %q", out, err, stderr)
	}
}

func TestEveryPromptedPassphraseIsTried(t *testing.T) {
	stego := hidden(t, "-k", "right")
	cases := []struct {
		name    string
		entries []string
		want    error
	}{
		{"right at the last prompt after blanks", []string{"", "", "right"}, nil},
		{"right at the last prompt after wrong ones", []string{"no", "no", "right"}, nil},
		{"right at the last prompt after both", []string{"", "no", "right"}, nil},
		{"only blanks", []string{"", "", "", "right"}, payload.ErrPassphraseRequired},
		{"only wrong ones", []string{"no", "no", "no", "right"}, payload.ErrDecrypt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prompts := stubTerminal(t, true, tc.entries...)
			out, _, err := run(t, "", "reveal", stego)
			if !errors.Is(err, tc.want) || (tc.want == nil && out != secret) {
				t.Errorf("reveal = %q, %v, want error %v", out, err, tc.want)
			}
			if *prompts != maxPassphraseAttempts {
				t.Errorf("%d passphrases were read, want %d", *prompts, maxPassphraseAttempts)
			}
		})
	}
}
