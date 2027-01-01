/*
©AngelaMos | 2026
passphrase.go

Passphrase acquisition from flag, environment, or a no-echo terminal prompt

-k comes first, then CRYPHA_PASSPHRASE, then the prompt. An empty -k is an
error, because somebody asked for a key and it got lost on the way. The prompt
reads stdin, so a payload that is piped in (-f -) needs one of the other two.
interactive and readSecret are variables, so that tests can replace them.

Connects to:
  hide.go - calls resolveHidePassphrase()
  reveal.go - calls passphraseFromFlagOrEnv() and promptPassphrase()
  config.go - has the name of the variable
  interactive_test.go - replaces interactive and readSecret
*/

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/CarterPerez-dev/crypha/internal/config"
	"github.com/CarterPerez-dev/crypha/internal/payload"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	promptEnterPassphrase   = "Passphrase: "
	promptConfirmPassphrase = "Confirm passphrase: "
	promptRetryPassphrase   = "Wrong passphrase, try again: "
	maxPassphraseAttempts   = 3
)

var (
	errPassphraseNonInteractive = errors.New("encryption requested but no passphrase provided; pass -k or set " + config.EnvPassphrase)
	errPassphraseMismatch       = errors.New("passphrases did not match")
)

var (
	interactive = func() bool { return term.IsTerminal(int(os.Stdin.Fd())) }
	readSecret  = func() ([]byte, error) { return term.ReadPassword(int(os.Stdin.Fd())) }
)

func passphraseFromFlagOrEnv(cmd *cobra.Command) ([]byte, error) {
	if flag := cmd.Flags().Lookup(flagPassphrase); flag.Changed {
		if flag.Value.String() == "" {
			return nil, payload.ErrEmptyPassphrase
		}
		return []byte(flag.Value.String()), nil
	}
	if env := os.Getenv(config.EnvPassphrase); env != "" {
		return []byte(env), nil
	}
	return nil, nil
}

func resolveHidePassphrase(cmd *cobra.Command) ([]byte, error) {
	pass, err := passphraseFromFlagOrEnv(cmd)
	if err != nil || pass != nil {
		return pass, err
	}
	if !encryptionRequested(cmd) {
		return nil, nil
	}
	if !interactive() {
		return nil, errPassphraseNonInteractive
	}
	return promptPassphraseConfirmed()
}

func encryptionRequested(cmd *cobra.Command) bool {
	encrypt, _ := cmd.Flags().GetBool(flagEncrypt)
	return encrypt || cmd.Flags().Changed(flagCipher) || cmd.Flags().Changed(flagStrength)
}

func promptPassphraseConfirmed() ([]byte, error) {
	first, err := promptPassphrase(promptEnterPassphrase)
	if err != nil {
		return nil, err
	}
	second, err := promptPassphrase(promptConfirmPassphrase)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(first, second) {
		return nil, errPassphraseMismatch
	}
	if len(first) == 0 {
		return nil, payload.ErrEmptyPassphrase
	}
	return first, nil
}

func promptPassphrase(prompt string) ([]byte, error) {
	fmt.Fprint(os.Stderr, prompt)
	pass, err := readSecret()
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, err
	}
	return pass, nil
}
