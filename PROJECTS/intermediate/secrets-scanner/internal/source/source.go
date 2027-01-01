/*
©AngelaMos | 2026
source.go

Source interface for scanner content providers, and what they share

Defines the Source interface: Chunks sends text chunks on a channel for the
pipeline to consume. The two implementations are Directory (filesystem walk)
and Git (commit history or staged index). Both send their content with
sendChunks, so a finding gets the same line number from either one. A blank file
gets a chunk as well, because the pipeline counts files by their chunks.

A file is only left out by its name if it is on the global path allowlist or if
the user excluded it. Everything else is opened, because a name says little. A
Git LFS pointer is named and not searched, because the file itself is elsewhere.
Compressed and binary files are named and searched as they are.

The rules read UTF-8, and one encoding is often not all of a file. Windows
PowerShell 5.1 appends UTF-16 to any file, and other shells append plain text to
UTF-16. So decodeText reads a file with UTF-16 in it in several ways: as a
whole, as the bytes are, and every line on its own. Only the first gets letters
above U+00FF right in big endian. What a file says is only certain if it is text
in one encoding. In any other, a value can have a wrong letter or run on into
what is stored next to it. Chunks of such a file are Inexact.

NotScanned says in plain words what the last scan left out although it could
hold a secret, one line for each reason, with the first few names. It stays
silent about the files that were left out by their name.

Connects to:
  source/directory.go - implements Source
  source/git.go - implements Source
  engine/pipeline.go - accepts a Source to begin scanning
  cli/scan.go - constructs a Directory source, and turns what NotScanned returns
    into warnings
  cli/git.go - constructs a Git source
*/

package source

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/CarterPerez-dev/portia/pkg/types"
)

const (
	linesPerChunk      = 50
	namesShown         = 5
	fewestLetters      = len("pwd=")
	shortestAssignment = len("pwd=12345678")

	zeroByte         = "\x00"
	textControls     = "\t\n\f\r\x1b"
	byteOrderMark    = "\ufeff"
	swappedLineFeed  = '\u0a00'
	littleEndianMark = "\xff\xfe"
	bigEndianMark    = "\xfe\xff"
)

const (
	tooLarge   = "file(s) over the size limit, which --max-size raises"
	compressed = "compressed file(s), whose content has to be extracted first"
	lfsPointer = "Git LFS pointer(s), whose files are stored elsewhere"
	binaryFile = "binary file(s), apart from plain text secrets " +
		"with a name next to them or a known format"
	submodule = "submodule(s), which are repositories of their own"
)

var byteOrders = map[string]binary.ByteOrder{
	littleEndianMark: binary.LittleEndian,
	bigEndianMark:    binary.BigEndian,
}

type signature struct {
	offset int
	bytes  string
}

var compressedFormats = map[string]signature{
	"7z":       {0, "7z\xbc\xaf\x27\x1c"},
	"PDF":      {0, "%PDF-"},
	"RAR":      {0, "Rar!\x1a\x07"},
	"bzip2":    {len("BZh9"), "1AY&SY"},
	"compress": {0, "\x1f\x9d"},
	"gzip":     {0, "\x1f\x8b"},
	"xz":       {0, "\xfd7zXZ\x00"},
	"zip":      {0, "PK\x03\x04"},
	"zstd":     {0, "\x28\xb5\x2f\xfd"},
}

var wholeLFSPointer = regexp.MustCompile(
	`^version https://git-lfs\.github\.com/spec/v1\n` +
		`(?:ext-\d-\w+ sha256:[0-9a-f]{64}\n)*` +
		`oid sha256:[0-9a-f]{64}\nsize \d+\n$`,
)

type Source interface {
	Chunks(ctx context.Context, out chan<- types.Chunk) error
	NotScanned() []string
	String() string
}

type gaps struct {
	notes []string
	paths map[string]map[string]bool
}

func (g *gaps) add(reason, path string) {
	if g.paths == nil {
		g.paths = make(map[string]map[string]bool)
	}
	if g.paths[reason] == nil {
		g.paths[reason] = make(map[string]bool)
	}
	g.paths[reason][path] = true
}

func (g *gaps) NotScanned() []string {
	lines := slices.Clone(g.notes)
	for _, reason := range slices.Sorted(maps.Keys(g.paths)) {
		names := slices.Sorted(maps.Keys(g.paths[reason]))
		count := len(names)
		if more := count - namesShown; more > 0 {
			names = append(names[:namesShown], fmt.Sprintf("and %d more", more))
		}
		lines = append(lines, fmt.Sprintf(
			"%d %s: %s", count, reason, strings.Join(names, ", "),
		))
	}
	return lines
}

type fileText struct {
	readings []string
	inexact  bool
}

func (g *gaps) decode(path string, data []byte) fileText {
	raw := string(data)
	if wholeLFSPointer.MatchString(raw) {
		g.add(lfsPointer, path)
		return fileText{}
	}

	text := decodeText(data)
	switch {
	case isCompressed(raw):
		g.add(compressed, path)
	case isBinary(text.readings[0]):
		g.add(binaryFile, path)
	default:
		return text
	}
	text.inexact = true
	return text
}

func isCompressed(content string) bool {
	for _, format := range compressedFormats {
		start := min(format.offset, len(content))
		if strings.HasPrefix(content[start:], format.bytes) {
			return true
		}
	}
	return false
}

func isBinary(text string) bool {
	if strings.Contains(text, zeroByte) {
		return true
	}
	return !utf8.ValidString(text) &&
		(strings.ContainsFunc(text, isNotInText) ||
			!strings.ContainsAny(text, " \n"))
}

func isNotInText(r rune) bool {
	return r < ' ' && !strings.ContainsRune(textControls, r)
}

func decodeText(data []byte) fileText {
	raw := string(data)
	order, marked := byteOrders[raw[:min(len(littleEndianMark), len(raw))]]
	if !marked && !strings.Contains(raw, zeroByte) {
		return fileText{readings: []string{raw}}
	}

	if data[len(data)-1] != 0 {
		data = append(data, 0)
	}
	if !marked {
		order = orderWithoutMark(data)
	}
	lines, misplaced := decodeLines(data, order)
	if order == nil {
		return fileText{readings: []string{raw, lines}}
	}
	whole := strings.TrimPrefix(decodeUTF16(data, order), byteOrderMark)
	if !marked {
		return fileText{readings: []string{raw, whole, lines}}
	}
	return fileText{
		readings: []string{whole, raw, lines},
		inexact: len(raw)%2 != 0 || misplaced || hasPlainText(raw, order) ||
			strings.ContainsRune(whole, swappedLineFeed),
	}
}

func hasPlainText(raw string, order binary.ByteOrder) bool {
	lines := strings.Split(raw, "\n")
	lineFeed := -1
	for i, line := range lines {
		lineFeed += len(line) + 1
		inPlace := (lineFeed%2 == 0) == (order == binary.LittleEndian)
		atLeast := shortestAssignment
		if i < len(lines)-1 && (!inPlace || strings.HasSuffix(line, "\r")) {
			atLeast = fewestLetters
		}

		end := line[strings.LastIndex(line, zeroByte)+1:]
		if len(end) >= atLeast && utf8.ValidString(end) &&
			!strings.ContainsFunc(end, isNotInText) {
			return true
		}
	}
	return false
}

func orderWithoutMark(data []byte) binary.ByteOrder {
	for mark, order := range byteOrders {
		letter := decodeUTF16(data[:min(len(mark), len(data))], order)
		if letter != "" && letter[0] <= unicode.MaxASCII &&
			!isBinary(decodeUTF16(data, order)) {
			return order
		}
	}
	return nil
}

func decodeLines(
	data []byte, whole binary.ByteOrder,
) (text string, misplaced bool) {
	lines := bytes.Split(data, []byte("\n"))
	offset := 0
	for i, line := range lines {
		var texts [][]byte
		for start := range min(2, len(line)) {
			even := (offset+start)%2 == 0
			fits := whole != nil && even == (whole == binary.LittleEndian)
			inWhole := fits && (even || start == 1)
			if !inWhole && hasLetters(line[start:]) {
				text := decodeUTF16(line[start:], binary.LittleEndian)
				texts = append(texts, []byte(text))
				misplaced = misplaced || !fits || line[0] == 0
			}
		}
		lines[i] = bytes.Join(texts, []byte(zeroByte))
		offset += len(line) + 1
	}
	return string(bytes.Join(lines, []byte("\n"))), misplaced
}

func hasLetters(data []byte) bool {
	letters := 0
	for i := 0; i+1 < len(data) && letters < fewestLetters; i += 2 {
		if data[i] < ' ' || data[i] > '~' || data[i+1] != 0 {
			letters = 0
			continue
		}
		letters++
	}
	return letters == fewestLetters
}

func decodeUTF16(data []byte, order binary.ByteOrder) string {
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = order.Uint16(data[2*i:])
	}
	return string(utf16.Decode(units))
}

func isSkipped(path string, excludes []string) bool {
	return isAllowlisted(path) || isExcluded(path, excludes)
}

func isExcluded(path string, patterns []string) bool {
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}
		if matched, _ := filepath.Match( //nolint:errcheck
			pattern, filepath.Base(path),
		); matched {
			return true
		}
		if strings.Contains(path, pattern) {
			return true
		}
	}
	return false
}

func splitIntoChunks(content string, origin types.Chunk) []types.Chunk {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	lines := strings.Split(content, "\n")
	var chunks []types.Chunk

	for i := 0; i < len(lines); i += linesPerChunk {
		end := min(i+linesPerChunk, len(lines))

		chunk := origin
		chunk.Content = strings.Join(lines[i:end], "\n")
		chunk.LineStart = i + 1
		if i > 0 {
			if strings.TrimSpace(chunk.Content) == "" {
				continue
			}
			chunk.Above = strings.Join(lines[i-types.LinesAbove:i], "\n")
		}

		chunks = append(chunks, chunk)
	}

	return chunks
}

func sendChunks(
	ctx context.Context,
	out chan<- types.Chunk,
	text fileText,
	origin types.Chunk,
) error {
	origin.Inexact = text.inexact
	for _, reading := range text.readings {
		for _, chunk := range splitIntoChunks(reading, origin) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case out <- chunk:
			}
		}
	}
	return nil
}
