/*
©AngelaMos | 2026
security_test.go

Test for the limit on passwords that are hashed at the same time

It is in the package core itself, because it occupies all hashSlots and then
looks whether another hash waits until they are free.

Tests:
  HashPassword and VerifyPassword wait for a free slot

Connects to:
  security.go - the code under test
*/

package core

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestPasswords_AFewAreHashedAtATimeAndTheRestWait(t *testing.T) {
	const password = "correct horse"
	hash, err := HashPassword(password)
	require.NoError(t, err)

	for name, work := range map[string]func() error{
		"hash": func() error {
			_, err := HashPassword(password)
			return err
		},
		"verify": func() error {
			_, err := VerifyPassword(password, hash)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			for range cap(hashSlots) {
				hashSlots <- struct{}{}
			}
			free := sync.OnceFunc(func() {
				for range cap(hashSlots) {
					<-hashSlots
				}
			})
			defer free()

			done := make(chan error, 1)
			go func() { done <- work() }()
			time.Sleep(500 * time.Millisecond)
			require.Empty(t, done, "did not wait for a free slot")

			free()
			require.NoError(t, <-done)
		})
	}
}
