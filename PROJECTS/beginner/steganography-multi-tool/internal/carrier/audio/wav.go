/*
©AngelaMos | 2026
wav.go

16-bit PCM WAV: a reader that takes the plain header or the extensible one used above 48 kHz or two channels, and a writer

A chunk ends where it says or where the file ends, whichever comes first. So a
recording that was written into a pipe, with 0xFFFFFFFF as its length, can be
read. A length that is too small is believed, and a recorder that was killed may
leave one behind. The rest of the sound is then missing in the stego, and with 0
there are no samples. An incomplete frame at the end is left out, because other
programs drop it, and payload bits in it would go with it. encodeWAV writes the
plain header only, so the speaker layout of an extensible one is lost.

Connects to:
  audio.go - calls decodeWAV() and encodeWAV(), and has pcm and the errors
*/

package audio

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
)

type wavHeader struct {
	FormatTag     uint16
	Channels      uint16
	SampleRate    uint32
	ByteRate      uint32
	BlockAlign    uint16
	BitsPerSample uint16
}

type wavExtension struct {
	Size        uint16
	ValidBits   uint16
	ChannelMask uint32
	SubFormat   [16]byte
}

func decodeWAV(data []byte) (pcm, error) {
	header, err := readWAVHeader(wavChunk(data, fmtTag))
	if err != nil {
		return pcm{}, err
	}
	if header.FormatTag != wavFormatPCM {
		return pcm{}, ErrNotPCM
	}
	if header.BitsPerSample != supportedBitDepth {
		return pcm{}, ErrUnsupportedBitDepth
	}
	if header.Channels == 0 || header.SampleRate == 0 {
		return pcm{}, ErrMalformedWAV
	}

	body := wavChunk(data, dataTag)
	numChannels := int(header.Channels)
	frames := len(body) / (bytesPerSample * numChannels)
	if frames == 0 {
		return pcm{}, ErrNoSamples
	}
	samples := make([]int16, frames*numChannels)
	for i := range samples {
		samples[i] = int16(binary.LittleEndian.Uint16(body[i*bytesPerSample:]))
	}

	return pcm{
		samples:     samples,
		numChannels: numChannels,
		sampleRate:  int(header.SampleRate),
	}, nil
}

func readWAVHeader(chunk []byte) (wavHeader, error) {
	r := bytes.NewReader(chunk)
	var header wavHeader
	if err := binary.Read(r, binary.LittleEndian, &header); err != nil {
		return wavHeader{}, ErrMalformedWAV
	}
	if header.FormatTag != wavFormatExtensible {
		return header, nil
	}
	var extension wavExtension
	if err := binary.Read(r, binary.LittleEndian, &extension); err != nil {
		return wavHeader{}, ErrMalformedWAV
	}
	if extension.SubFormat == pcmSubFormat {
		header.FormatTag = wavFormatPCM
	}
	return header, nil
}

func wavChunk(data, tag []byte) []byte {
	rest := data[sniffHeaderBytes:]
	for len(rest) >= chunkHeaderBytes {
		found := hasPrefix(rest, tag)
		size := uint64(binary.LittleEndian.Uint32(rest[riffTagBytes:]))
		rest = rest[chunkHeaderBytes:]
		if found {
			return rest[:min(size, uint64(len(rest)))]
		}
		rest = rest[min(size+size%2, uint64(len(rest))):]
	}
	return nil
}

func encodeWAV(out io.Writer, src pcm) error {
	frameBytes := src.numChannels * bytesPerSample
	header, err := binary.Append(nil, binary.LittleEndian, wavHeader{
		FormatTag:     wavFormatPCM,
		Channels:      uint16(src.numChannels),
		SampleRate:    uint32(src.sampleRate),
		ByteRate:      uint32(src.sampleRate * frameBytes),
		BlockAlign:    uint16(frameBytes),
		BitsPerSample: supportedBitDepth,
	})
	if err != nil {
		return fmt.Errorf("crypha/audio: encode wav header: %w", err)
	}
	samples := make([]byte, 0, len(src.samples)*bytesPerSample)
	for _, sample := range src.samples {
		samples = binary.LittleEndian.AppendUint16(samples, uint16(sample))
	}

	body := appendChunk(bytes.Clone(waveTag), fmtTag, header)
	body = appendChunk(body, dataTag, samples)
	_, err = out.Write(appendChunk(nil, riffTag, body))
	return err
}

func appendChunk(file, tag, body []byte) []byte {
	file = append(file, tag...)
	file = binary.LittleEndian.AppendUint32(file, uint32(len(body)))
	return append(file, body...)
}
