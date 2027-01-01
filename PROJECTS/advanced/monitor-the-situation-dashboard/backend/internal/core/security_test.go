/*
©AngelaMos | 2026
security_test.go

Tests for the hashes of passwords, the random tokens, and the wait for a hash

They are in the package core itself, because some of them occupy all hashSlots
and then look what happens to the next password. Those run in synctest bubbles,
so nobody really waits.

Tests:
  A hash has a salt of its own and costs 64 MiB, and only its password fits
  A stored value that is no hash of this kind is an error, not a wrong password
  A hash is out of date if any of its parameters is not the current one
  A refresh token is too random to be guessed
  A password waits for a free slot, whether it is new, known or of nobody
  It waits no longer than its request may take

Connects to:
  security.go - the code under test
*/

package core

import (
	"context"
	"encoding/base64"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

const testPassword = "correct horse"

func TestHashPassword_IsSaltedAndExpensive(t *testing.T) {
	var hashes []string
	for range 2 {
		hash, err := HashPassword(t.Context(), testPassword)
		require.NoError(t, err)
		require.True(t,
			strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=1,p=4$"), hash)
		for password, isRight := range map[string]bool{
			testPassword: true, "Correct horse": false, "": false,
		} {
			fits, err := VerifyPassword(t.Context(), password, hash)
			require.NoError(t, err)
			require.Equal(t, isRight, fits, password)
		}
		hashes = append(hashes, hash)
	}
	require.NotEqual(t, hashes[0], hashes[1])
}

func TestVerifyPassword_AnythingButAHashIsAnError(t *testing.T) {
	hash, err := HashPassword(t.Context(), testPassword)
	require.NoError(t, err)
	for name, stored := range map[string]string{
		"nothing":           "",
		"the password":      testPassword,
		"another algorithm": strings.Replace(hash, "argon2id", "argon2i", 1),
		"another version":   strings.Replace(hash, "v=19", "v=16", 1),
		"no version":        strings.Replace(hash, "v=19", "19", 1),
		"no parameters":     strings.Replace(hash, "m=65536", "65536", 1),
		"a broken salt":     strings.Replace(hash, "p=4$", "p=4$!", 1),
		"a broken end":      hash + "!",
	} {
		fits, err := VerifyPassword(t.Context(), testPassword, stored)
		require.Error(t, err, name)
		require.False(t, fits, name)
	}
}

func TestNeedsRehash_IfAnyParameterIsAnother(t *testing.T) {
	hash, err := HashPassword(t.Context(), testPassword)
	require.NoError(t, err)
	require.False(t, needsRehash(hash))
	for name, other := range map[string]string{
		"memory":  strings.Replace(hash, "m=65536", "m=8192", 1),
		"time":    strings.Replace(hash, "t=1", "t=2", 1),
		"threads": strings.Replace(hash, "p=4", "p=1", 1),
		"length":  hash[:len(hash)-4],
	} {
		require.True(t, needsRehash(other), name)
	}
}

func TestGenerateRefreshToken_CannotBeGuessed(t *testing.T) {
	const randomBytes = 32
	var tokens []string
	for range 2 {
		token, err := GenerateRefreshToken()
		require.NoError(t, err)
		random, err := base64.URLEncoding.DecodeString(token)
		require.NoError(t, err)
		require.Len(t, random, randomBytes)
		tokens = append(tokens, token)
	}
	require.NotEqual(t, tokens[0], tokens[1])
}

func passwordWork(t *testing.T) map[string]func(ctx context.Context) error {
	t.Helper()
	hash, err := HashPassword(t.Context(), testPassword)
	require.NoError(t, err)
	logIn := func(ctx context.Context, stored *string) error {
		_, _, err := VerifyPasswordTimingSafe(ctx, testPassword, stored)
		return err
	}
	return map[string]func(ctx context.Context) error{
		"a new password": func(ctx context.Context) error {
			_, err := HashPassword(ctx, testPassword)
			return err
		},
		"a login": func(ctx context.Context) error {
			return logIn(ctx, &hash)
		},
		"a login with an unknown address": func(ctx context.Context) error {
			return logIn(ctx, nil)
		},
	}
}

func occupyHashSlots(t *testing.T) (free func()) {
	t.Helper()
	require.NoError(t, hashSlots.Acquire(t.Context(), maxParallelHashes))
	free = sync.OnceFunc(func() { hashSlots.Release(maxParallelHashes) })
	t.Cleanup(free)
	return free
}

func TestPasswords_AFewAreHashedAtATimeAndTheRestWait(t *testing.T) {
	for name, work := range passwordWork(t) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				free := occupyHashSlots(t)
				done := make(chan error, 1)
				go func() { done <- work(t.Context()) }()
				synctest.Wait()
				require.Empty(t, done, "did not wait for a free slot")

				free()
				require.NoError(t, <-done)
			})
		})
	}
}

func TestPasswords_NoneWaitsLongerThanItsRequestMayTake(t *testing.T) {
	const limit = 12 * time.Second
	for name, work := range passwordWork(t) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				occupyHashSlots(t)
				request, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()

				started := time.Now()
				require.ErrorIs(t, work(request), context.DeadlineExceeded)
				require.Equal(t, limit, time.Since(started))
			})
		})
	}
}
