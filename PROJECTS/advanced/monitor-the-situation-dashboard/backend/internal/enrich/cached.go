/*
©AngelaMos | 2026
cached.go

Keeps in Redis for a week what a service says about an IP address

Lookup only asks the service if there is no answer yet. The same addresses come
up every hour, and a free account at GreyNoise has only 50 lookups a week. An
address that the service does not know is remembered as well, an error is not.
If Redis does not work, every lookup asks the service.

Key exports:
  Cached, NewCached - Lookup() with the cache in front of a service
  LookupFunc - The function that asks the service

Connects to:
  cached.go - in abuseipdb, greynoise and isc, puts it in front of a client
*/

package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	answerTTL   = 7 * 24 * time.Hour
	unknownMark = "unknown"
)

type LookupFunc[V any] func(ctx context.Context, ip string) (V, error)

type Cached[V any] struct {
	rdb        *redis.Client
	prefix     string
	lookup     LookupFunc[V]
	errUnknown error
}

func NewCached[V any](
	rdb *redis.Client,
	prefix string,
	lookup LookupFunc[V],
	errUnknown error,
) *Cached[V] {
	return &Cached[V]{
		rdb:        rdb,
		prefix:     prefix,
		lookup:     lookup,
		errUnknown: errUnknown,
	}
}

func (c *Cached[V]) Lookup(ctx context.Context, ip string) (V, error) {
	var verdict V
	key := c.prefix + ip
	if raw, err := c.rdb.Get(ctx, key).Bytes(); err == nil {
		if string(raw) == unknownMark {
			return verdict, c.errUnknown
		}
		if err := json.Unmarshal(raw, &verdict); err == nil {
			return verdict, nil
		}
	}

	verdict, err := c.lookup(ctx, ip)
	switch {
	case errors.Is(err, c.errUnknown):
		c.rdb.Set(ctx, key, unknownMark, answerTTL)
	case err == nil:
		if raw, marshalErr := json.Marshal(verdict); marshalErr == nil {
			c.rdb.Set(ctx, key, raw, answerTTL)
		}
	}
	return verdict, err
}
