/*
©AngelaMos | 2026
cli.go

Descriptive catalog metadata for each carrier, surfaced by the formats command and the wizard

The keys are the names that the carriers register with. A carrier without an
entry still works, but both lists show it without a description. The wizard also
gets the extension of the file name that it suggests from Output. The Notes are
not shown anywhere.

Key exports:
  FormatDetails - The catalog, with one entry for each carrier
  FormatDetail - What a carrier does, which covers it takes, what it writes

Connects to:
  report.go - Formats() prints the catalog as a table or as JSON
  model.go - formatItems() and outputExt() use it for the wizard
  covers_test.go (image) - compares the Output of images with a real stego
*/

package config

type FormatDetail struct {
	Blurb      string
	CoverInput string
	Output     string
	Notes      string
}

var FormatDetails = map[string]FormatDetail{
	"image": {
		Blurb:      "LSB of RGB pixel data",
		CoverInput: "PNG or 24-bit BMP",
		Output:     "PNG",
		Notes:      "alpha channel untouched; paletted and 16-bit covers are rejected",
	},
	"audio": {
		Blurb:      "LSB of 16-bit PCM samples",
		CoverInput: "16-bit PCM WAV or FLAC",
		Output:     "WAV",
		Notes:      "FLAC covers are decoded and re-emitted as WAV",
	},
	"qr": {
		Blurb:      "Reed-Solomon-correctable error injection",
		CoverInput: "UTF-8 text (the QR's visible content)",
		Output:     "PNG",
		Notes:      "capacity is tens of bytes, so an encrypted envelope will not fit",
	},
	"text": {
		Blurb:      "zero-width U+200B and U+2060 characters",
		CoverInput: "any UTF-8 text",
		Output:     "text",
		Notes:      "the payload is appended to the cover as invisible characters",
	},
	"pdf": {
		Blurb:      "embedded attachment, metadata, or append-after-EOF",
		CoverInput: "PDF",
		Output:     "PDF",
		Notes:      "default technique is a lossless embedded-file attachment",
	},
}
