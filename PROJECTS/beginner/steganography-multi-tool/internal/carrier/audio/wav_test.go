/*
©AngelaMos | 2026
wav_test.go

Tests for the headers and chunk layouts that covers arrive with, and for the WAV files crypha writes

waveFile builds the covers chunk by chunk, because encodeWAV knows one layout.

Tests:
  Extensible headers are read, and unsupported ones lead to the error that fits
  Samples are found in any order of chunks, and if their length is too large
  Reveal gives back all that Capacity promises, even if the last frame is cut
  A length or a sample count that a file only claims is never allocated
  The stego keeps the channels and the sample rate of its cover
  encodeWAV writes the same bytes as go-audio

Connects to:
  wav.go, audio.go - the code under test
  audio_test.go - makes the samples, the payloads and a FLAC without frames
*/

package audio

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	goaudio "github.com/go-audio/audio"
	"github.com/go-audio/wav"
)

const (
	formatFloat     = 3
	unknownSize     = 0xFFFFFFFF
	surroundChans   = 6
	highSampleRate  = 96_000
	allocationLimit = 16 << 20
)

var floatSubFormat = append([]byte{formatFloat}, pcmSubFormat[1:]...)

func chunk(id string, body []byte) []byte {
	out := binary.LittleEndian.AppendUint32([]byte(id), uint32(len(body)))
	out = append(out, body...)
	if len(body)%2 == 1 {
		out = append(out, 0)
	}
	return out
}

func claimedChunk(id string, size uint32, body []byte) []byte {
	return append(binary.LittleEndian.AppendUint32([]byte(id), size), body...)
}

func waveFile(chunks ...[]byte) []byte {
	return chunk("RIFF", slices.Concat(append([][]byte{waveTag}, chunks...)...))
}

func fmtBody(tag, channels uint16, rate uint32, bits uint16) []byte {
	align := channels * bits / bitsPerByte
	out := binary.LittleEndian.AppendUint16(nil, tag)
	out = binary.LittleEndian.AppendUint16(out, channels)
	out = binary.LittleEndian.AppendUint32(out, rate)
	out = binary.LittleEndian.AppendUint32(out, rate*uint32(align))
	out = binary.LittleEndian.AppendUint16(out, align)
	return binary.LittleEndian.AppendUint16(out, bits)
}

func extensibleBody(channels uint16, rate uint32, bits uint16, subFormat []byte) []byte {
	const extensionBytes, channelMask = 22, 0
	out := fmtBody(wavFormatExtensible, channels, rate, bits)
	out = binary.LittleEndian.AppendUint16(out, extensionBytes)
	out = binary.LittleEndian.AppendUint16(out, bits)
	out = binary.LittleEndian.AppendUint32(out, channelMask)
	return append(out, subFormat...)
}

func sampleBody(samples []int16) []byte {
	out := make([]byte, 0, len(samples)*supportedBitDepth/bitsPerByte)
	for _, s := range samples {
		out = binary.LittleEndian.AppendUint16(out, uint16(s))
	}
	return out
}

func TestExtensiblePCMCoversAreAccepted(t *testing.T) {
	secret := []byte("beyond 48 kHz")
	samples := pseudoSamples(roomySlots-roomySlots%surroundChans, 3)
	cases := []struct {
		name     string
		channels uint16
		rate     uint32
	}{
		{"96 kHz stereo", 2, highSampleRate},
		{"5.1 surround", surroundChans, sampleRate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cover := waveFile(
				chunk("fmt ", extensibleBody(tc.channels, tc.rate, supportedBitDepth, pcmSubFormat[:])),
				chunk("data", sampleBody(samples)),
			)
			if n, err := (audioCarrier{}).Capacity(bytes.NewReader(cover)); err != nil || n != capacityFromSlots(len(samples)) {
				t.Fatalf("Capacity = %d, %v, want %d", n, err, capacityFromSlots(len(samples)))
			}
			var stego bytes.Buffer
			if err := (audioCarrier{}).Hide(bytes.NewReader(cover), secret, &stego); err != nil {
				t.Fatalf("Hide: %v", err)
			}
			if got, err := (audioCarrier{}).Reveal(bytes.NewReader(stego.Bytes())); err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("Reveal = %q, %v, want %q", got, err, secret)
			}
			written, err := decodeWAV(stego.Bytes())
			if err != nil {
				t.Fatalf("decode the stego WAV: %v", err)
			}
			if written.numChannels != int(tc.channels) || written.sampleRate != int(tc.rate) {
				t.Errorf("stego WAV has %d channels at %d Hz, want %d at %d", written.numChannels, written.sampleRate, tc.channels, tc.rate)
			}
			for i, s := range written.samples {
				if s&^1 != samples[i]&^1 {
					t.Fatalf("sample %d changed from %d to %d, more than its low bit", i, samples[i], s)
				}
			}
		})
	}
}

func TestUnsupportedWAVHeadersAreNamed(t *testing.T) {
	samples := chunk("data", sampleBody(pseudoSamples(coverSlots, 1)))
	cases := []struct {
		name   string
		format []byte
		want   error
	}{
		{"float", chunk("fmt ", fmtBody(formatFloat, 1, sampleRate, supportedBitDepth)), ErrNotPCM},
		{"8-bit", chunk("fmt ", fmtBody(wavFormatPCM, 1, sampleRate, rejectDepth)), ErrUnsupportedBitDepth},
		{"extensible float", chunk("fmt ", extensibleBody(2, highSampleRate, supportedBitDepth, floatSubFormat)), ErrNotPCM},
		{"extensible 24-bit", chunk("fmt ", extensibleBody(2, highSampleRate, 24, pcmSubFormat[:])), ErrUnsupportedBitDepth},
		{"extensible without its extension", chunk("fmt ", fmtBody(wavFormatExtensible, 2, highSampleRate, supportedBitDepth)), ErrMalformedWAV},
		{"short format chunk", chunk("fmt ", fmtBody(wavFormatPCM, 1, sampleRate, supportedBitDepth)[:14]), ErrMalformedWAV},
		{"no format chunk", nil, ErrMalformedWAV},
		{"no channels", chunk("fmt ", fmtBody(wavFormatPCM, 0, sampleRate, supportedBitDepth)), ErrMalformedWAV},
		{"no sample rate", chunk("fmt ", fmtBody(wavFormatPCM, 1, 0, supportedBitDepth)), ErrMalformedWAV},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cover := waveFile(tc.format, samples)
			if err := (audioCarrier{}).Hide(bytes.NewReader(cover), []byte("x"), &bytes.Buffer{}); err != tc.want {
				t.Errorf("Hide = %v, want %v", err, tc.want)
			}
			if n, err := (audioCarrier{}).Capacity(bytes.NewReader(cover)); err != tc.want {
				t.Errorf("Capacity = %d, %v, want %v", n, err, tc.want)
			}
			if _, err := (audioCarrier{}).Reveal(bytes.NewReader(cover)); err != tc.want {
				t.Errorf("Reveal = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestSamplesAreFoundBetweenOtherChunks(t *testing.T) {
	samples := pseudoSamples(coverSlots, 8)
	format := chunk("fmt ", fmtBody(wavFormatPCM, 1, sampleRate, supportedBitDepth))
	data := chunk("data", sampleBody(samples))
	oddSized := chunk("LIST", []byte("INFOISFT\x05\x00\x00\x00crypha!"))
	cases := map[string][]byte{
		"metadata first":           waveFile(oddSized, format, data),
		"metadata between":         waveFile(format, oddSized, data),
		"metadata last":            waveFile(format, data, oddSized),
		"samples before format":    waveFile(data, format),
		"streamed, size unknown":   waveFile(format, claimedChunk("data", unknownSize, sampleBody(samples))),
		"samples cut short by one": waveFile(format, claimedChunk("data", uint32(2*coverSlots+2), sampleBody(samples))),
	}
	for name, cover := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := decodeWAV(cover)
			if err != nil {
				t.Fatalf("decodeWAV: %v", err)
			}
			if !slices.Equal(got.samples, samples) {
				t.Fatalf("read %d samples that differ from the %d written", len(got.samples), len(samples))
			}
		})
	}
}

func TestReportedCapacityIsAlwaysRecoverable(t *testing.T) {
	for _, channels := range []uint16{1, 2, surroundChans} {
		for count := coverSlots; count < coverSlots+2*bitsPerByte; count++ {
			cover := waveFile(
				chunk("fmt ", fmtBody(wavFormatPCM, channels, sampleRate, supportedBitDepth)),
				chunk("data", sampleBody(pseudoSamples(count, count))),
			)
			n, err := (audioCarrier{}).Capacity(bytes.NewReader(cover))
			if err != nil {
				t.Fatalf("Capacity of %d samples on %d channels: %v", count, channels, err)
			}
			secret := pseudoBytes(n, count)
			var stego bytes.Buffer
			if err := (audioCarrier{}).Hide(bytes.NewReader(cover), secret, &stego); err != nil {
				t.Fatalf("%d samples on %d channels: Hide of the reported %d bytes: %v", count, channels, n, err)
			}
			if got, err := (audioCarrier{}).Reveal(bytes.NewReader(stego.Bytes())); err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("%d samples on %d channels: Reveal = %d bytes, %v, want the %d that were hidden", count, channels, len(got), err, n)
			}
			written := len(wavChunk(stego.Bytes(), dataTag))
			if extra := written % (int(channels) * bytesPerSample); extra != 0 {
				t.Fatalf("%d samples on %d channels: the stego ends with %d bytes of an incomplete frame", count, channels, extra)
			}
		}
	}
}

func allocatedBy(call func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	call()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestClaimedSizesAreNotAllocated(t *testing.T) {
	const claimedBytes, claimedSamples = 1 << 30, 1 << 27
	format := fmtBody(wavFormatPCM, 1, sampleRate, supportedBitDepth)
	cases := map[string][]byte{
		"format chunk":      waveFile(claimedChunk("fmt ", claimedBytes, format)),
		"LIST chunk":        waveFile(claimedChunk("LIST", claimedBytes, []byte("INFO")), chunk("fmt ", format)),
		"smpl chunk":        waveFile(claimedChunk("smpl", claimedBytes, []byte("INFO")), chunk("fmt ", format)),
		"FLAC sample count": flacWithoutFrames(t, claimedSamples),
	}
	for name, cover := range cases {
		t.Run(name, func(t *testing.T) {
			spent := allocatedBy(func() {
				if n, err := (audioCarrier{}).Capacity(bytes.NewReader(cover)); err == nil {
					t.Errorf("Capacity = %d for a file without samples", n)
				}
			})
			if spent > allocationLimit {
				t.Errorf("allocated %d MiB for a %d-byte file", spent>>20, len(cover))
			}
		})
	}
}

func TestStegoKeepsTheHeaderOfTheCover(t *testing.T) {
	const headerBytes = 44
	cases := []struct {
		name     string
		channels uint16
		rate     uint32
	}{
		{"mono speech", 1, 8_000},
		{"stereo music", 2, sampleRate},
		{"5.1 surround", surroundChans, highSampleRate},
		{"64 channels", 64, highSampleRate},
		{"2 GHz", 1, 2_000_000_000},
		{"highest rate the header holds", 1, math.MaxUint32},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			frames := roomySlots / int(tc.channels)
			cover := waveFile(
				chunk("fmt ", fmtBody(wavFormatPCM, tc.channels, tc.rate, supportedBitDepth)),
				chunk("data", sampleBody(pseudoSamples(frames*int(tc.channels), 4))),
			)
			var stego bytes.Buffer
			spent := allocatedBy(func() {
				if err := (audioCarrier{}).Hide(bytes.NewReader(cover), []byte("x"), &stego); err != nil {
					t.Errorf("Hide: %v", err)
				}
			})
			if !bytes.HasPrefix(stego.Bytes(), cover[:headerBytes]) {
				t.Errorf("the stego starts with\n% x, want\n% x", stego.Bytes()[:min(headerBytes, stego.Len())], cover[:headerBytes])
			}
			if spent > allocationLimit {
				t.Errorf("allocated %d MiB for a %d-byte cover", spent>>20, len(cover))
			}
		})
	}
}

func TestWAVFilesMatchThoseOfGoAudio(t *testing.T) {
	audio := pcm{samples: pseudoSamples(roomySlots, 6), numChannels: 2, sampleRate: highSampleRate}
	var ours bytes.Buffer
	if err := encodeWAV(&ours, audio); err != nil {
		t.Fatalf("encodeWAV: %v", err)
	}

	file, err := os.Create(filepath.Join(t.TempDir(), "theirs.wav"))
	if err != nil {
		t.Fatalf("create file: %v", err)
	}
	defer func() { _ = file.Close() }()
	data := make([]int, len(audio.samples))
	for i, sample := range audio.samples {
		data[i] = int(sample)
	}
	enc := wav.NewEncoder(file, audio.sampleRate, supportedBitDepth, audio.numChannels, wavFormatPCM)
	if err := enc.Write(&goaudio.IntBuffer{
		Format: &goaudio.Format{NumChannels: audio.numChannels, SampleRate: audio.sampleRate},
		Data:   data,
	}); err != nil {
		t.Fatalf("go-audio write: %v", err)
	}
	if err := enc.Close(); err != nil {
		t.Fatalf("go-audio close: %v", err)
	}
	theirs, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if !bytes.Equal(ours.Bytes(), theirs) {
		t.Errorf("%d bytes that differ from the %d bytes go-audio writes", ours.Len(), len(theirs))
	}
}
