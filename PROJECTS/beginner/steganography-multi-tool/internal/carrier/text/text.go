/*
©AngelaMos | 2026
text.go

Zero-width Unicode text carrier that appends an invisible framed payload after cover text

U+200B is a 0 and U+2060 is a 1, so every byte of the payload makes the text 24
bytes longer. A frame starts with a magic number and the length. A text can have
several frames, left over from an older payload or inside the new one. findFrame
takes the one that ends last, and of two that end together the one that starts
first.

Key exports:
  Format - Name of the carrier in the registry
  ErrNoPayload - There is no complete frame in the text

Connects to:
  carrier.go - has the interface, and the registry that init adds it to
  bitio.go - splits the payload into bits and joins them again
*/

package text

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"unicode/utf8"

	"github.com/CarterPerez-dev/crypha/internal/bitio"
	"github.com/CarterPerez-dev/crypha/internal/carrier"
)

const (
	Format = "text"

	zeroRune rune = 0x200B
	oneRune  rune = 0x2060

	bitsPerByte = 8
	lengthBytes = 4
	lengthBits  = lengthBytes * bitsPerByte

	unboundedCapacity = math.MaxInt32
)

var (
	textMagic     = [4]byte{0x7A, 0x57, 0x43, 0x52}
	textMagicBits = bytesToBits(textMagic[:])
)

var (
	ErrEmptyPayload = errors.New("crypha/text: empty payload")
	ErrNoPayload    = errors.New("crypha/text: no crypha payload found")
)

type textCarrier struct{}

func init() {
	carrier.Register(textCarrier{})
}

func (textCarrier) Format() string {
	return Format
}

func (textCarrier) Hide(cover io.Reader, payload []byte, out io.Writer) error {
	if len(payload) == 0 {
		return ErrEmptyPayload
	}

	coverBytes, err := io.ReadAll(cover)
	if err != nil {
		return fmt.Errorf("crypha/text: read cover: %w", err)
	}

	frame := make([]byte, 0, len(textMagic)+lengthBytes+len(payload))
	frame = append(frame, textMagic[:]...)
	var lenField [lengthBytes]byte
	binary.BigEndian.PutUint32(lenField[:], uint32(len(payload)))
	frame = append(frame, lenField[:]...)
	frame = append(frame, payload...)

	zw := make([]byte, 0, len(frame)*bitsPerByte*utf8.UTFMax)
	reader := bitio.NewReader(frame)
	for {
		bit, rerr := reader.ReadBit()
		if rerr != nil {
			break
		}
		zw = utf8.AppendRune(zw, runeForBit(bit))
	}

	if _, err := out.Write(coverBytes); err != nil {
		return err
	}
	_, err = out.Write(zw)
	return err
}

func (textCarrier) Reveal(stego io.Reader) ([]byte, error) {
	data, err := io.ReadAll(stego)
	if err != nil {
		return nil, fmt.Errorf("crypha/text: read stego: %w", err)
	}
	payload, ok := findFrame(extractBits(data))
	if !ok {
		return nil, ErrNoPayload
	}
	return payload, nil
}

func (textCarrier) Capacity(_ io.Reader) (int, error) {
	return unboundedCapacity, nil
}

func (textCarrier) Sniff(stego io.ReadSeeker) bool {
	data, err := io.ReadAll(stego)
	if err != nil {
		return false
	}
	_, ok := findFrame(extractBits(data))
	return ok
}

func runeForBit(bit byte) rune {
	if bit == 1 {
		return oneRune
	}
	return zeroRune
}

func findFrame(bits []byte) ([]byte, bool) {
	start, end := 0, 0
	for at := 0; at+len(textMagicBits) <= len(bits); at++ {
		if !matchAt(bits, textMagicBits, at) {
			continue
		}
		from, to, ok := payloadRange(bits, at+len(textMagicBits))
		if ok && to > end {
			start, end = from, to
		}
	}
	return bitsToBytes(bits[start:end]), end > 0
}

func extractBits(data []byte) []byte {
	bits := make([]byte, 0, len(data))
	for _, r := range string(data) {
		switch r {
		case zeroRune:
			bits = append(bits, 0)
		case oneRune:
			bits = append(bits, 1)
		}
	}
	return bits
}

func bytesToBits(b []byte) []byte {
	out := make([]byte, 0, len(b)*bitsPerByte)
	for _, by := range b {
		for shift := bitsPerByte - 1; shift >= 0; shift-- {
			out = append(out, (by>>uint(shift))&1)
		}
	}
	return out
}

func bitsToBytes(bits []byte) []byte {
	writer := bitio.NewWriter()
	for _, bit := range bits {
		writer.WriteBit(bit)
	}
	return writer.Bytes()
}

func matchAt(haystack, needle []byte, at int) bool {
	if at+len(needle) > len(haystack) {
		return false
	}
	for i := range needle {
		if haystack[at+i] != needle[i] {
			return false
		}
	}
	return true
}

func payloadRange(bits []byte, headerStart int) (start, end int, ok bool) {
	start = headerStart + lengthBits
	if start > len(bits) {
		return 0, 0, false
	}
	length := binary.BigEndian.Uint32(bitsToBytes(bits[headerStart:start]))
	if length == 0 || uint64(length)*bitsPerByte > uint64(len(bits)-start) {
		return 0, 0, false
	}
	return start, start + int(length)*bitsPerByte, true
}
