/*
©AngelaMos | 2026
envelope_test.go

Round-trip, integrity, and hardening tests for the payload envelope

The two envelopes in hex were built with other libraries. A change that makes
them unreadable does the same to the stego files that people already have.

Tests:
  A payload comes back plain, compressed, and encrypted with either cipher
  Envelopes built with other libraries open
  One changed bit in the header, the ciphertext or the tag makes Unpack fail
  A damaged body fails the checksum, whether it is encrypted or not
  A wrong or missing key, bad magic, another version and a cut envelope fail

Connects to:
  envelope.go, crypto.go, payload.go - the code under test
  limits_test.go - has paramsOffset, and uses the secret from here
*/

package payload

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash/crc32"
	"strings"
	"testing"
)

var secret = []byte("the eagle lands at midnight -- coordinates 41.40N 2.17E")

func TestRoundTrip(t *testing.T) {
	pass := []byte("correct horse battery staple")
	cases := []struct {
		name string
		opts Options
	}{
		{"plain", Options{}},
		{"compressed", Options{Compress: true}},
		{"encrypted-chacha", Options{Passphrase: pass}},
		{"encrypted-aes", Options{Passphrase: pass, Cipher: CipherAES256GCM}},
		{"encrypted-compressed", Options{Passphrase: pass, Compress: true}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, err := Pack(secret, tc.opts)
			if err != nil {
				t.Fatalf("Pack: %v", err)
			}
			got, err := Unpack(env, tc.opts.Passphrase)
			if err != nil {
				t.Fatalf("Unpack: %v", err)
			}
			if !bytes.Equal(got, secret) {
				t.Errorf("round-trip mismatch: got %q", got)
			}
		})
	}
}

func TestWrongPassphraseFails(t *testing.T) {
	env, err := Pack(secret, Options{Passphrase: []byte("right")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(env, []byte("wrong")); !errors.Is(err, ErrDecrypt) {
		t.Errorf("got %v want ErrDecrypt", err)
	}
}

func TestMissingPassphraseFails(t *testing.T) {
	env, err := Pack(secret, Options{Passphrase: []byte("right")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unpack(env, nil); !errors.Is(err, ErrPassphraseRequired) {
		t.Errorf("got %v want ErrPassphraseRequired", err)
	}
}

func TestEnvelopesBuiltByOtherLibrariesOpen(t *testing.T) {
	const passphrase, message = "correct horse battery staple", "meet at noon"
	const params, salt, nonce = "000000030001000004", "000102030405060708090a0b0c0d0e0f", "a0a1a2a3a4a5a6a7a8a9aaab"
	envelopes := map[string]string{
		"chacha20": "c71a9e5b 01 01 00" + params + salt + nonce +
			"0000001c 9b6aed253a6344f7f1af7468be7f735876945e077c21b601263039e6 a9767b41",
		"aes256gcm, compressed": "c71a9e5b 01 03 01" + params + salt + nonce +
			"0000001e a9d5f519c651509a67e2dd06e48ce87e41bf233fde0da9b03dc3dba16097 cd64e71f",
	}
	for name, fields := range envelopes {
		t.Run(name, func(t *testing.T) {
			env, err := hex.DecodeString(strings.ReplaceAll(fields, " ", ""))
			if err != nil {
				t.Fatalf("decode hex: %v", err)
			}
			if got, err := Unpack(env, []byte(passphrase)); err != nil || string(got) != message {
				t.Errorf("Unpack = %q, %v, want %q", got, err, message)
			}
		})
	}
}

func TestAlteredEnvelopeDoesNotOpen(t *testing.T) {
	const (
		flagsOffset  = len(magic) + versionLen
		cipherOffset = flagsOffset + flagsLen
		saltOffset   = paramsOffset + paramsLen
		nonceOffset  = saltOffset + saltLen
		bodyOffset   = nonceOffset + nonceLen + lenField
	)
	sealed, err := Pack(secret, Options{Passphrase: []byte("right")})
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	checksumOffset := len(sealed) - crcField
	cases := []struct {
		name   string
		offset int
		bit    byte
	}{
		{"compressed flag", flagsOffset, flagCompressed},
		{"unused flag", flagsOffset, 1 << 7},
		{"cipher", cipherOffset, cipherIDAES256GCM},
		{"time cost", paramsOffset + 3, 1},
		{"salt", saltOffset, 1},
		{"nonce", nonceOffset, 1},
		{"ciphertext", bodyOffset, 1},
		{"tag", checksumOffset - 1, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := bytes.Clone(sealed)
			env[tc.offset] ^= tc.bit
			binary.BigEndian.PutUint32(env[checksumOffset:], crc32.ChecksumIEEE(env[bodyOffset:checksumOffset]))
			if got, err := Unpack(env, []byte("right")); !errors.Is(err, ErrDecrypt) || got != nil {
				t.Errorf("Unpack = %d bytes, %v, want ErrDecrypt and no data", len(got), err)
			}
		})
	}
}

func TestDamagedBodyFailsTheChecksum(t *testing.T) {
	for name, opts := range map[string]Options{"plain": {}, "encrypted": {Passphrase: []byte("right")}} {
		t.Run(name, func(t *testing.T) {
			env, err := Pack(secret, opts)
			if err != nil {
				t.Fatalf("Pack: %v", err)
			}
			env[len(env)-crcField-1] ^= 1
			if _, err := Unpack(env, opts.Passphrase); !errors.Is(err, ErrChecksumMismatch) {
				t.Errorf("Unpack = %v, want ErrChecksumMismatch", err)
			}
		})
	}
}

func TestBadMagic(t *testing.T) {
	env, _ := Pack(secret, Options{})
	env[0] ^= 0xFF
	if _, err := Unpack(env, nil); !errors.Is(err, ErrBadMagic) {
		t.Errorf("got %v want ErrBadMagic", err)
	}
}

func TestVersionReject(t *testing.T) {
	env, _ := Pack(secret, Options{})
	env[len(magic)] = 0x7F
	if _, err := Unpack(env, nil); !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("got %v want ErrUnsupportedVersion", err)
	}
}

func TestTruncated(t *testing.T) {
	env, _ := Pack(secret, Options{})
	if _, err := Unpack(env[:5], nil); !errors.Is(err, ErrTruncated) {
		t.Errorf("got %v want ErrTruncated", err)
	}
}

func TestEmptyPayload(t *testing.T) {
	if _, err := Pack(nil, Options{}); !errors.Is(err, ErrEmptyPayload) {
		t.Errorf("got %v want ErrEmptyPayload", err)
	}
}

func TestHostileParamsRejected(t *testing.T) {
	env, err := Pack(secret, Options{Passphrase: []byte("right")})
	if err != nil {
		t.Fatal(err)
	}
	timeOff := len(magic) + 1 + 1 + 1
	for i := 0; i < 4; i++ {
		env[timeOff+i] = 0
	}
	if _, err := Unpack(env, []byte("right")); !errors.Is(err, ErrBadParams) {
		t.Errorf("got %v want ErrBadParams", err)
	}
}

func TestValidateAndIsEncrypted(t *testing.T) {
	plain, _ := Pack(secret, Options{})
	enc, _ := Pack(secret, Options{Passphrase: []byte("k")})

	if err := Validate(plain); err != nil {
		t.Errorf("Validate(plain): %v", err)
	}
	if err := Validate([]byte("garbage")); err == nil {
		t.Error("Validate(garbage) should fail")
	}
	if e, _ := IsEncrypted(plain); e {
		t.Error("plain reported encrypted")
	}
	if e, _ := IsEncrypted(enc); !e {
		t.Error("encrypted reported plain")
	}
}

func TestStrengthParams(t *testing.T) {
	if p := paramsForStrength(StrengthHigh); p.memory != argonHighMemory || p.time != argonHighTime {
		t.Errorf("high params wrong: %+v", p)
	}
	if p := paramsForStrength(StrengthDefault); p.memory != argonDefaultMemory {
		t.Errorf("default params wrong: %+v", p)
	}
}

func TestOverheadMatchesEnvelope(t *testing.T) {
	plain := []byte("a modest secret")

	clear, err := Pack(plain, Options{})
	if err != nil {
		t.Fatalf("pack plaintext: %v", err)
	}
	if got := len(clear) - len(plain); got != Overhead(false) {
		t.Errorf("plaintext overhead = %d, Overhead(false) = %d", got, Overhead(false))
	}

	sealed, err := Pack(plain, Options{Passphrase: []byte("pw"), Cipher: CipherChaCha20})
	if err != nil {
		t.Fatalf("pack encrypted: %v", err)
	}
	if got := len(sealed) - len(plain); got != Overhead(true) {
		t.Errorf("encrypted overhead = %d, Overhead(true) = %d", got, Overhead(true))
	}
}
