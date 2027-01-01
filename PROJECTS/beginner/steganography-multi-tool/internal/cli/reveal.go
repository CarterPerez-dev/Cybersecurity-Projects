/*
©AngelaMos | 2026
reveal.go

The reveal command: extract the envelope from a stego file and unpack the payload

A passphrase from -k or CRYPHA_PASSPHRASE is tried first. After that a user on a
terminal is asked up to three times. A payload that is not encrypted could come
from anybody. With -k that is an error. With the variable it is only a warning,
because an exported passphrase stays set for files that need none. The payload
goes to stdout and the status line to stderr, so a pipe gets the payload alone.

Connects to:
  root.go - adds the command
  engine.go - Reveal() finds the envelope and opens it
  passphrase.go - has the passphrase and the prompt
  io.go - writes the payload
  report.go - prints the status line, or the JSON
*/

package cli

import (
	"errors"
	"fmt"
	"os"

	"github.com/CarterPerez-dev/crypha/internal/config"
	"github.com/CarterPerez-dev/crypha/internal/engine"
	"github.com/CarterPerez-dev/crypha/internal/payload"
	"github.com/CarterPerez-dev/crypha/internal/report"
	"github.com/spf13/cobra"
)

const notEncryptedWarning = config.BinaryName + ": warning: " + config.EnvPassphrase +
	" is set, but this payload is not encrypted, so anyone could have written it"

var errNotEncrypted = errors.New("this payload is not encrypted, so anyone could have written it; leave out -k to read it anyway")

func newRevealCmd() *cobra.Command {
	var format, in, out string

	cmd := &cobra.Command{
		Use:   cmdReveal + " [-i] STEGO",
		Short: "Reveal a hidden payload from a stego file",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			path, err := pathFromFlagOrArg(in, args)
			if err != nil {
				return err
			}
			if path == "" {
				return errNoStego
			}

			stego, err := os.ReadFile(path)
			if err != nil {
				return err
			}

			pass, err := passphraseFromFlagOrEnv(cmd)
			if err != nil {
				return err
			}
			res, err := revealWithPassphrase(format, stego, pass)
			if err != nil {
				return err
			}
			if len(pass) > 0 && !res.Encrypted {
				if err := reportUnusedKey(cmd); err != nil {
					return err
				}
			}

			if jsonEnabled(cmd) {
				if out != "" {
					if err := writeOutputFile(out, res.Data); err != nil {
						return err
					}
				}
				return report.RevealJSON(cmd.OutOrStdout(), res, out)
			}

			outPath, err := writeRevealed(cmd, res.Data, out)
			if err != nil {
				return err
			}
			return report.RevealStatus(cmd.ErrOrStderr(), res, outPath)
		},
	}

	f := cmd.Flags()
	f.StringVar(&format, flagFormat, "", "force a carrier format (auto-detect if omitted)")
	f.StringVarP(&in, flagIn, shortIn, "", "stego input path (or pass as an argument)")
	f.StringVarP(&out, flagOut, shortOut, "", "write the revealed payload here (default stdout)")
	f.StringP(flagPassphrase, shortPassphrase, "", "passphrase for an encrypted payload; an unencrypted one is refused")

	return cmd
}

func reportUnusedKey(cmd *cobra.Command) error {
	if cmd.Flags().Changed(flagPassphrase) {
		return errNotEncrypted
	}
	_, err := fmt.Fprintln(cmd.ErrOrStderr(), notEncryptedWarning)
	return err
}

func revealWithPassphrase(format string, stego, pass []byte) (engine.RevealResult, error) {
	for prompts := 0; ; prompts++ {
		res, err := engine.Reveal(engine.RevealRequest{Format: format, Stego: stego, Passphrase: pass})
		if err == nil {
			return res, nil
		}
		if prompts == maxPassphraseAttempts || !shouldReprompt(err) {
			return engine.RevealResult{}, err
		}
		pass, err = promptPassphrase(promptForError(err))
		if err != nil {
			return engine.RevealResult{}, err
		}
	}
}

func shouldReprompt(err error) bool {
	return interactive() &&
		(errors.Is(err, payload.ErrPassphraseRequired) || errors.Is(err, payload.ErrDecrypt))
}

func promptForError(err error) string {
	if errors.Is(err, payload.ErrPassphraseRequired) {
		return promptEnterPassphrase
	}
	return promptRetryPassphrase
}
