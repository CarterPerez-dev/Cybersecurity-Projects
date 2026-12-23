/*
©AngelaMos | 2026
config.go

Name, version, environment variable, and descriptions shared by the CLI and the wizard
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
