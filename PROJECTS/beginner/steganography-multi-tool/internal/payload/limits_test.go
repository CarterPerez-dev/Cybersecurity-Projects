/*
©AngelaMos | 2026
limits_test.go

Tests for the size and cost limits that hold no matter what an envelope asks for

envelopeInflatingTo builds a small envelope that inflates to a chosen size.

Tests:
  Unpack inflates 256 MiB but no more, and does not use the memory for the rest
  A payload that is too long for the length field is refused
  Pack does not compress what Unpack would refuse to inflate
  Deriving a key takes 16 passes and 2 GiB at most
  An empty passphrase is an error and never leads to plaintext

Connects to:
  payload.go, envelope.go, compress.go, crypto.go - the code under test
  envelope_test.go - has the secret, and uses paramsOffset from here
*/

package payload

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"runtime"
	"testing"
)

const paramsOffset = len(magic) + versionLen + flagsLen + cipherLen

func envelopeInflatingTo(t *testing.T, size int) []byte {
	t.Helper()
	var stream bytes.Buffer
	w, err := flate.NewWriter(&stream, flate.BestCompression)
	if err != nil {
		t.Fatalf("flate writer: %v", err)
	}
	block := make([]byte, 1<<20)
	if _, err := w.Write(block); err != nil {
		t.Fatalf("deflate block: %v", err)
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("flush block: %v", err)
	}
	body := bytes.Repeat(stream.Bytes(), size/len(block))
	stream.Reset()
	if _, err := w.Write(block[:size%len(block)]); err != nil {
		t.Fatalf("deflate tail: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close stream: %v", err)
	}
	body = append(body, stream.Bytes()...)

	env := append(magic[:], currentVersion, flagCompressed)
	env = binary.BigEndian.AppendUint32(env, uint32(len(body)))
	env = append(env, body...)
	return binary.BigEndian.AppendUint32(env, crc32.ChecksumIEEE(body))
}

func allocatedBy(call func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	call()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestUnpackInflatesUpToTheLimitOnly(t *testing.T) {
	atLimit, err := Unpack(envelopeInflatingTo(t, maxCompressible), nil)
	if err != nil || len(atLimit) != maxCompressible {
		t.Fatalf("Unpack at the limit = %d bytes, %v, want %d bytes", len(atLimit), err, maxCompressible)
	}
	overLimit := envelopeInflatingTo(t, maxCompressible+1)
	if data, err := Unpack(overLimit, nil); !errors.Is(err, ErrOverCompressLimit) {
		t.Fatalf("a %d-byte envelope inflated to %d bytes with err %v, want ErrOverCompressLimit", len(overLimit), len(data), err)
	}

	const bombBytes = 8 * maxCompressible
	bomb := envelopeInflatingTo(t, bombBytes)
	spent := allocatedBy(func() {
		if data, err := Unpack(bomb, nil); !errors.Is(err, ErrOverCompressLimit) {
			t.Errorf("a %d-byte envelope inflated to %d bytes with err %v, want ErrOverCompressLimit", len(bomb), len(data), err)
		}
	})
	if spent > bombBytes {
		t.Errorf("allocated %d MiB to refuse an envelope that inflates to %d MiB", spent>>20, bombBytes>>20)
	}
}

func TestPayloadsBeyondTheLengthFieldAreRefused(t *testing.T) {
	largest := make([]byte, maxEnvelope-Overhead(false))
	if n, err := EnvelopeSize(largest, Options{}); err != nil || n != maxEnvelope {
		t.Errorf("EnvelopeSize of the largest payload = %d, %v, want %d", n, err, maxEnvelope)
	}
	sealed := Options{Passphrase: []byte("right")}
	cases := []struct {
		name string
		data []byte
		opts Options
	}{
		{"one byte more", make([]byte, len(largest)+1), Options{}},
		{"encryption overhead", largest, sealed},
	}
	for _, tc := range cases {
		if env, err := Pack(tc.data, tc.opts); !errors.Is(err, ErrOverEnvelopeLimit) {
			t.Errorf("%s: Pack = %d bytes, %v, want ErrOverEnvelopeLimit", tc.name, len(env), err)
		}
		if n, err := EnvelopeSize(tc.data, tc.opts); !errors.Is(err, ErrOverEnvelopeLimit) {
			t.Errorf("%s: EnvelopeSize = %d, %v, want ErrOverEnvelopeLimit", tc.name, n, err)
		}
	}
}

func TestPackCompressesOnlyWhatUnpackReturns(t *testing.T) {
	data := make([]byte, maxCompressible+1)
	if _, err := Pack(data, Options{Compress: true}); !errors.Is(err, ErrOverCompressLimit) {
		t.Fatalf("Pack compressed = %v, want ErrOverCompressLimit", err)
	}
	if _, err := EnvelopeSize(data, Options{Compress: true}); !errors.Is(err, ErrOverCompressLimit) {
		t.Fatalf("EnvelopeSize compressed = %v, want ErrOverCompressLimit", err)
	}
	env, err := Pack(data, Options{})
	if err != nil {
		t.Fatalf("Pack uncompressed: %v", err)
	}
	if got, err := Unpack(env, nil); err != nil || len(got) != len(data) {
		t.Fatalf("Unpack uncompressed = %d bytes, %v, want %d bytes", len(got), err, len(data))
	}
}

func TestKeyDerivationCostIsBounded(t *testing.T) {
	cases := []struct {
		name   string
		params kdfParams
		want   error
	}{
		{"default profile", paramsForStrength(StrengthDefault), nil},
		{"high profile", paramsForStrength(StrengthHigh), nil},
		{"time at the limit", kdfParams{argonMaxTime, argonDefaultMemory, argonThreads}, nil},
		{"time over the limit", kdfParams{argonMaxTime + 1, argonDefaultMemory, argonThreads}, ErrBadParams},
		{"largest time", kdfParams{1<<32 - 1, argonDefaultMemory, argonThreads}, ErrBadParams},
		{"no time", kdfParams{0, argonDefaultMemory, argonThreads}, ErrBadParams},
		{"memory over the limit", kdfParams{argonDefaultTime, argonMaxMemory + 1, argonThreads}, ErrBadParams},
		{"too little memory for the threads", kdfParams{argonDefaultTime, 8*uint32(argonThreads) - 1, argonThreads}, ErrBadParams},
		{"no threads", kdfParams{argonDefaultTime, argonDefaultMemory, 0}, ErrBadParams},
	}
	sealed, err := Pack(secret, Options{Passphrase: []byte("right")})
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := bytes.Clone(sealed)
			binary.BigEndian.PutUint32(env[paramsOffset:], tc.params.time)
			binary.BigEndian.PutUint32(env[paramsOffset+4:], tc.params.memory)
			env[paramsOffset+8] = tc.params.threads
			if err := Validate(env); !errors.Is(err, tc.want) {
				t.Fatalf("Validate = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestEmptyPassphraseIsNotARequestForPlaintext(t *testing.T) {
	if env, err := Pack(secret, Options{Passphrase: []byte{}}); !errors.Is(err, ErrEmptyPassphrase) {
		t.Fatalf("Pack = %d bytes, %v, want ErrEmptyPassphrase", len(env), err)
	}
}
