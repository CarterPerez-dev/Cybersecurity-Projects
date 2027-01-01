/*
©AngelaMos | 2026
cache.go

A cache for what is known about a credential or a key ID

Its keys come out of requests, so strangers can write into it. It keeps the
SHA-256 of a key and never the key itself. Put() first drops all that has run
out, and a full cache takes nothing new. The cache has no lock of its own, so
whoever uses it has to hold one.

Key exports:
  Cache - With Get() and Put()
  CacheLimit - The highest number of entries

Connects to:
  verifier.go - keeps decisions, and key IDs that the issuer does not have
  gateway.go - keeps the decisions of the range's gateway
*/

package verifier

import (
	"crypto/sha256"
	"maps"
	"time"
)

const CacheLimit = 4096

type Cache[V any] map[[sha256.Size]byte]cached[V]

type cached[V any] struct {
	value   V
	expires time.Time
}

func (c Cache[V]) Get(key string, now time.Time) (V, bool) {
	held := c[sha256.Sum256([]byte(key))]

	return held.value, !held.lapsed(now)
}

func (c Cache[V]) Put(key string, value V, now, expires time.Time) {
	maps.DeleteFunc(c, func(_ [sha256.Size]byte, held cached[V]) bool {
		return held.lapsed(now)
	})

	digest := sha256.Sum256([]byte(key))
	if _, held := c[digest]; held || len(c) < CacheLimit {
		c[digest] = cached[V]{value: value, expires: expires}
	}
}

func (c cached[V]) lapsed(now time.Time) bool {
	return now.After(c.expires)
}
