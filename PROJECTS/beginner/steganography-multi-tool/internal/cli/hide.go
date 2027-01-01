/*
©AngelaMos | 2026
hide.go

The hide command: pack a payload into the envelope and embed it in a cover

The stego file is built in memory and written last, so there is no file if the
payload, the passphrase or the cover is refused. --cipher and --strength ask for
encryption just like --encrypt. buildOptions checks both of them before anybody
has to type a passphrase.

Connects to:
  root.go - adds the command
  engine.go - Hide() does the work
  io.go - reads the payload and writes the stego file
  passphrase.go - finds the passphrase or asks for it
  report.go - HideSummary() prints the receipt
*/

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/CarterPerez-dev/crypha/internal/config"
	"github.com/CarterPerez-dev/crypha/internal/engine"
	"github.com/CarterPerez-dev/crypha/internal/payload"
	"github.com/CarterPerez-dev/crypha/internal/report"
	"github.com/spf13/cobra"
)

var (
	errUnknownCipher   = errors.New("unknown cipher")
	errUnknownStrength = errors.New("unknown key-derivation strength")
)

func newHideCmd() *cobra.Command {
	var (
		format, technique string
		in, out           string
		message, file     string
		cipher, strength  string
		compress          bool
	)

	cmd := &cobra.Command{
		Use:   cmdHide + " --format F -i COVER -o OUT (-m MSG | -f FILE)",
		Short: "Hide a payload inside a cover file",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			data, err := readPayloadSource(cmd, message, file)
			if err != nil {
				return err
			}

			opts, err := buildOptions(compress, cipher, strength)
			if err != nil {
				return err
			}
			opts.Passphrase, err = resolveHidePassphrase(cmd)
			if err != nil {
				return err
			}

			cover, err := os.ReadFile(in)
			if err != nil {
				return err
			}

			var stego bytes.Buffer
			res, err := engine.Hide(engine.HideRequest{
				Format:    format,
				Technique: technique,
				Cover:     bytes.NewReader(cover),
				Payload:   data,
				Out:       &stego,
				Options:   opts,
			})
			if err != nil {
				return err
			}

			if err := writeOutputFile(out, stego.Bytes()); err != nil {
				return err
			}
			return report.HideSummary(cmd.OutOrStdout(), res, out, jsonEnabled(cmd))
		},
	}

	f := cmd.Flags()
	f.StringVar(&format, flagFormat, "", "carrier format: image, audio, qr, text, pdf")
	f.StringVarP(&in, flagIn, shortIn, "", "cover input path")
	f.StringVarP(&out, flagOut, shortOut, "", "stego output path")
	f.StringVarP(&message, flagMessage, shortMessage, "", "inline message payload")
	f.StringVarP(&file, flagFile, shortFile, "", "payload file path (- for stdin)")
	f.Bool(flagEncrypt, false, "encrypt the payload with a passphrase")
	f.StringP(flagPassphrase, shortPassphrase, "", "passphrase, implies --encrypt (prefer the prompt or "+config.EnvPassphrase+")")
	f.BoolVar(&compress, flagCompress, false, "compress the payload before hiding")
	f.StringVar(&cipher, flagCipher, string(payload.CipherChaCha20), "cipher: chacha20 or aes256gcm, implies --encrypt")
	f.StringVar(&strength, flagStrength, string(payload.StrengthDefault), "key-derivation strength: default or high, implies --encrypt")
	f.StringVar(&technique, flagTechnique, "", "pdf technique: attachment, metadata, or append")
	markRequired(cmd, flagFormat, flagIn, flagOut)

	return cmd
}

func buildOptions(compress bool, cipher, strength string) (payload.Options, error) {
	c := payload.Cipher(cipher)
	if c != payload.CipherChaCha20 && c != payload.CipherAES256GCM {
		return payload.Options{}, fmt.Errorf("%w: %q", errUnknownCipher, cipher)
	}
	s := payload.Strength(strength)
	if s != payload.StrengthDefault && s != payload.StrengthHigh {
		return payload.Options{}, fmt.Errorf("%w: %q", errUnknownStrength, strength)
	}
	return payload.Options{
		Compress: compress,
		Cipher:   c,
		Strength: s,
	}, nil
}
