// ©AngelaMos | 2026
// cache.go

package verifier

import (
	"crypto/sha256"
	"maps"
	"time"
)

// CacheLimit is far more than khaos's probes can add before their entries
// lapse, and few enough to look through on every insert.
const CacheLimit = 4096

// Cache is a memory that strangers write to, because its keys are credentials
// and key names out of their requests. It holds the digest of a key and never
// the key, drops what has lapsed, and when it is full takes nothing new. A
// caller guards it with a mutex of its own.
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

// lapsed is true of the zero entry, which is what a missing key reads as.
func (c cached[V]) lapsed(now time.Time) bool {
	return now.After(c.expires)
}
