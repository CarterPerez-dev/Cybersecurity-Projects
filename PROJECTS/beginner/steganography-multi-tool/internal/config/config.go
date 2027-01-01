/*
©AngelaMos | 2026
config.go

Name, version, environment variable, and descriptions shared by the CLI and the wizard

The wizard needs only the name and the variable, the command line uses all of
them. A release has to raise Version here by hand, because no git tag and no
build flag sets it.

Connects to:
  root.go - builds the command and its help from these constants
  report.go - prints the name and the version
  passphrase.go, model.go - read the variable that EnvPassphrase names
*/

package config

const (
	BinaryName       = "crypha"
	Version          = "0.1.0"
	EnvPassphrase    = "CRYPHA_PASSPHRASE"
	ShortDescription = "Multi-format steganography for images, audio, QR, text, and PDFs"
	LongDescription  = "crypha hides a message or a file inside five carrier types " +
		"(image, audio, QR, zero-width text, PDF), encrypted if you give it a " +
		"passphrase, and extracts it back, from a scriptable CLI or an " +
		"interactive TUI."
)
