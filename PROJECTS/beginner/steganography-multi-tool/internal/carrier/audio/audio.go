/*
©AngelaMos | 2026
audio.go

LSB audio carrier for 16-bit PCM WAV covers, accepting FLAC covers decoded to WAV

The low bits of the samples hold a length of 32 bits and then the payload, from
the first sample on. The stego is always a WAV file, and the tags of its cover
are lost. A small FLAC file can unpack to gigabytes, so decodeFLAC counts the
samples and gives up above 2^29.

Key exports:
  Format - Name of the carrier in the registry
  ErrNotPCM, ErrTooManySamples and others - Why a file cannot be used

Connects to:
  carrier.go - has the interface, and the registry that init adds it to
  wav.go - reads and writes the WAV files
  bitio.go - splits the payload into bits and joins them again
*/

package audio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/CarterPerez-dev/crypha/internal/bitio"
	"github.com/CarterPerez-dev/crypha/internal/carrier"
	"github.com/mewkiz/flac"
)

const (
	Format = "audio"

	bitsPerByte       = 8
	lengthPrefixBytes = 4
	lengthPrefixBits  = lengthPrefixBytes * bitsPerByte

	supportedBitDepth   = 16
	bytesPerSample      = supportedBitDepth / bitsPerByte
	wavFormatPCM        = 1
	wavFormatExtensible = 0xFFFE

	riffTagBytes     = 4
	riffSizeBytes    = 4
	waveTagOffset    = riffTagBytes + riffSizeBytes
	waveTagBytes     = 4
	sniffHeaderBytes = waveTagOffset + waveTagBytes
	chunkHeaderBytes = riffTagBytes + riffSizeBytes
)

var (
	riffTag = []byte("RIFF")
	waveTag = []byte("WAVE")
	fmtTag  = []byte("fmt ")
	dataTag = []byte("data")
	flacTag = []byte("fLaC")

	pcmSubFormat = [16]byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71}

	maxSamples = 1 << 29
)

var (
	ErrEmptyPayload        = errors.New("crypha/audio: empty payload")
	ErrUnsupportedFormat   = errors.New("crypha/audio: cover must be a 16-bit PCM WAV or a FLAC file")
	ErrUnsupportedBitDepth = errors.New("crypha/audio: audio must be 16-bit, provide 16-bit PCM WAV or 16-bit FLAC")
	ErrMalformedWAV        = errors.New("crypha/audio: WAV header is incomplete or invalid")
	ErrMalformedFLAC       = errors.New("crypha/audio: FLAC frames have a different number of channels than the header says")
	ErrTooManySamples      = errors.New("crypha/audio: FLAC covers over 536 million samples are not supported, convert the file to WAV first")
	ErrNotPCM              = errors.New("crypha/audio: WAV must be uncompressed PCM")
	ErrNoSamples           = errors.New("crypha/audio: cover contains no audio samples")
	ErrPayloadTooLarge     = errors.New("crypha/audio: payload exceeds carrier capacity")
	ErrTooSmall            = errors.New("crypha/audio: audio is too small to contain a payload")
	ErrNoPayload           = errors.New("crypha/audio: no crypha payload found")
)

type pcm struct {
	samples     []int16
	numChannels int
	sampleRate  int
}

type audioCarrier struct{}

func init() {
	carrier.Register(audioCarrier{})
}

func (audioCarrier) Format() string {
	return Format
}

func (audioCarrier) Hide(cover io.Reader, payload []byte, out io.Writer) error {
	if len(payload) == 0 {
		return ErrEmptyPayload
	}

	data, err := io.ReadAll(cover)
	if err != nil {
		return fmt.Errorf("crypha/audio: read cover: %w", err)
	}
	src, err := decodeCover(data)
	if err != nil {
		return err
	}

	framed := frame(payload)
	needBits := len(framed) * bitsPerByte
	if needBits > len(src.samples) {
		return fmt.Errorf("%w: need %d bytes, capacity is %d", ErrPayloadTooLarge, len(payload), capacityFromSlots(len(src.samples)))
	}

	reader := bitio.NewReader(framed)
	for slot := 0; slot < needBits; slot++ {
		bit, rerr := reader.ReadBit()
		if rerr != nil {
			return rerr
		}
		src.samples[slot] = (src.samples[slot] &^ 1) | int16(bit)
	}

	return encodeWAV(out, src)
}

func (audioCarrier) Reveal(stego io.Reader) ([]byte, error) {
	data, err := io.ReadAll(stego)
	if err != nil {
		return nil, fmt.Errorf("crypha/audio: read stego: %w", err)
	}
	if !isWAV(data) {
		return nil, ErrUnsupportedFormat
	}

	src, err := decodeWAV(data)
	if err != nil {
		return nil, err
	}
	slots := len(src.samples)
	if slots < lengthPrefixBits {
		return nil, ErrTooSmall
	}

	length := binary.BigEndian.Uint32(readBits(src.samples, 0, lengthPrefixBits))
	maxPayload := capacityFromSlots(slots)
	if length == 0 || uint64(length) > uint64(maxPayload) {
		return nil, ErrNoPayload
	}

	payloadBits := int(length) * bitsPerByte
	return readBits(src.samples, lengthPrefixBits, payloadBits), nil
}

func (audioCarrier) Capacity(cover io.Reader) (int, error) {
	data, err := io.ReadAll(cover)
	if err != nil {
		return 0, fmt.Errorf("crypha/audio: read cover: %w", err)
	}
	src, err := decodeCover(data)
	if err != nil {
		return 0, err
	}
	return capacityFromSlots(len(src.samples)), nil
}

func (audioCarrier) Sniff(stego io.ReadSeeker) bool {
	head := make([]byte, sniffHeaderBytes)
	if _, err := io.ReadFull(stego, head); err != nil {
		return false
	}
	return isWAV(head)
}

func decodeCover(data []byte) (pcm, error) {
	switch {
	case isWAV(data):
		return decodeWAV(data)
	case hasPrefix(data, flacTag):
		return decodeFLAC(data)
	default:
		return pcm{}, ErrUnsupportedFormat
	}
}

func decodeFLAC(data []byte) (pcm, error) {
	stream, err := flac.New(bytes.NewReader(data))
	if err != nil {
		return pcm{}, fmt.Errorf("crypha/audio: decode flac: %w", err)
	}
	defer func() { _ = stream.Close() }()

	if stream.Info.BitsPerSample != supportedBitDepth {
		return pcm{}, ErrUnsupportedBitDepth
	}

	numChannels := int(stream.Info.NChannels)
	claimed := stream.Info.NSamples * uint64(numChannels)
	samples := make([]int16, 0, min(claimed, uint64(len(data))))
	for {
		f, ferr := stream.ParseNext()
		if ferr == io.EOF {
			break
		}
		if ferr != nil {
			return pcm{}, fmt.Errorf("crypha/audio: read flac frame: %w", ferr)
		}
		if len(f.Subframes) != numChannels {
			return pcm{}, ErrMalformedFLAC
		}
		block := len(f.Subframes[0].Samples)
		if len(samples)+block*numChannels > maxSamples {
			return pcm{}, ErrTooManySamples
		}
		for i := 0; i < block; i++ {
			for _, sub := range f.Subframes {
				samples = append(samples, int16(sub.Samples[i]))
			}
		}
	}
	if len(samples) == 0 {
		return pcm{}, ErrNoSamples
	}

	return pcm{
		samples:     samples,
		numChannels: numChannels,
		sampleRate:  int(stream.Info.SampleRate),
	}, nil
}

func capacityFromSlots(slots int) int {
	usable := slots - lengthPrefixBits
	if usable < 0 {
		return 0
	}
	return usable / bitsPerByte
}

func frame(payload []byte) []byte {
	framed := make([]byte, lengthPrefixBytes+len(payload))
	binary.BigEndian.PutUint32(framed, uint32(len(payload)))
	copy(framed[lengthPrefixBytes:], payload)
	return framed
}

func readBits(samples []int16, startSlot, count int) []byte {
	writer := bitio.NewWriter()
	for slot := startSlot; slot < startSlot+count; slot++ {
		writer.WriteBit(byte(samples[slot] & 1))
	}
	return writer.Bytes()
}

func isWAV(data []byte) bool {
	return len(data) >= sniffHeaderBytes &&
		hasPrefix(data, riffTag) &&
		bytes.Equal(data[waveTagOffset:waveTagOffset+waveTagBytes], waveTag)
}

func hasPrefix(data, prefix []byte) bool {
	return len(data) >= len(prefix) && bytes.Equal(data[:len(prefix)], prefix)
}
