/*
AngelaMos | 2026
security.go

Hashes passwords with Argon2id, and makes and hashes random tokens

A password hash contains its salt and its parameters. If those are not the
current ones, VerifyPasswordTimingSafe also returns a new hash to store. It does
the same work when there is no account, so that the time of the answer does not
tell whether an address is registered. It then compares with hashOfNoPassword,
which only has the form of a hash, so the start of the program does not have to
make one. Only four hashes are made at a time, because each takes 64 MiB and a
burst of logins would need more memory than the backend has. The others wait for
their turn, but not longer than until the time of their request is over.

Key exports:
  HashPassword, VerifyPassword - Make a hash, or compare a password with one
  VerifyPasswordTimingSafe - The check for a login, as described above
  GenerateSecureToken, GenerateRefreshToken - Random bytes in base64
  HashToken - SHA-256 of a token

Connects to:
  service.go (auth), service.go (user) - hash and check the passwords
  jwt.go - makes and hashes the refresh tokens
*/

package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/sync/semaphore"
)

const (
	argonTime    = 1
	argonMemory  = 64 * 1024
	argonThreads = 4
	argonKeyLen  = 32
	saltLength   = 16

	maxParallelHashes = 4
)

var hashSlots = semaphore.NewWeighted(maxParallelHashes)

func argonKey(
	ctx context.Context,
	password string,
	salt []byte,
	params argonParams,
) ([]byte, error) {
	if err := hashSlots.Acquire(ctx, 1); err != nil {
		return nil, fmt.Errorf("wait for a password hash: %w", err)
	}
	defer hashSlots.Release(1)

	return argon2.IDKey(
		[]byte(password),
		salt,
		params.time,
		params.memory,
		params.threads,
		params.keyLen,
	), nil
}

func HashPassword(ctx context.Context, password string) (string, error) {
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	hash, err := argonKey(ctx, password, salt, argonParams{
		memory:  argonMemory,
		time:    argonTime,
		threads: argonThreads,
		keyLen:  argonKeyLen,
	})
	if err != nil {
		return "", err
	}

	return encodeHash(salt, hash), nil
}

func encodeHash(salt, hash []byte) string {
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		argonMemory,
		argonTime,
		argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	)
}

func VerifyPassword(
	ctx context.Context,
	password, encodedHash string,
) (bool, error) {
	params, salt, hash, err := decodeHash(encodedHash)
	if err != nil {
		return false, err
	}

	otherHash, err := argonKey(ctx, password, salt, *params)
	if err != nil {
		return false, err
	}

	return subtle.ConstantTimeCompare(hash, otherHash) == 1, nil
}

var hashOfNoPassword = encodeHash(
	make([]byte, saltLength),
	make([]byte, argonKeyLen),
)

func VerifyPasswordTimingSafe(
	ctx context.Context,
	password string,
	encodedHash *string,
) (bool, string, error) {
	if encodedHash == nil || *encodedHash == "" {
		_, err := VerifyPassword(ctx, password, hashOfNoPassword)
		return false, "", err
	}

	valid, err := VerifyPassword(ctx, password, *encodedHash)
	if err != nil || !valid || !needsRehash(*encodedHash) {
		return valid, "", err
	}

	newHash, err := HashPassword(ctx, password)
	if err != nil {
		//nolint:nilerr // password verified successfully; rehash failure is non-critical
		return true, "", nil
	}

	return true, newHash, nil
}

type argonParams struct {
	memory  uint32
	time    uint32
	threads uint8
	keyLen  uint32
}

func decodeHash(encodedHash string) (*argonParams, []byte, []byte, error) {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 {
		return nil, nil, nil, fmt.Errorf("invalid hash format")
	}

	if parts[1] != "argon2id" {
		return nil, nil, nil, fmt.Errorf("unsupported algorithm: %s", parts[1])
	}

	var version int
	_, err := fmt.Sscanf(parts[2], "v=%d", &version)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid version: %w", err)
	}

	if version != argon2.Version {
		return nil, nil, nil, fmt.Errorf("incompatible version: %d", version)
	}

	params := &argonParams{}
	_, err = fmt.Sscanf(
		parts[3],
		"m=%d,t=%d,p=%d",
		&params.memory,
		&params.time,
		&params.threads,
	)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid params: %w", err)
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode salt: %w", err)
	}

	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode hash: %w", err)
	}

	//nolint:gosec // G115: hash length is always small (32 bytes for Argon2id)
	params.keyLen = uint32(len(hash))

	return params, salt, hash, nil
}

func needsRehash(encodedHash string) bool {
	params, _, _, err := decodeHash(encodedHash)
	if err != nil {
		return true
	}

	return params.memory != argonMemory ||
		params.time != argonTime ||
		params.threads != argonThreads ||
		params.keyLen != argonKeyLen
}

func GenerateSecureToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("generate random bytes: %w", err)
	}
	return base64.URLEncoding.EncodeToString(bytes), nil
}

func GenerateRefreshToken() (string, error) {
	return GenerateSecureToken(32)
}

func HashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}
