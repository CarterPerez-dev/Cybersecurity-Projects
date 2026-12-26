// ©AngelaMos | 2026
// cached.go

package enrich

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	verdictTTL  = 6 * time.Hour
	unknownTTL  = 30 * time.Minute
	unknownMark = "unknown"
)

type LookupFunc[V any] func(ctx context.Context, ip string) (V, error)

// A lookup service allows few requests a day, and the same addresses come up
// again every hour.
type Cached[V any] struct {
	rdb        *redis.Client
	prefix     string
	lookup     LookupFunc[V]
	errUnknown error
}

// An address that the service does not know has to be cached too, so errUnknown
// must be the error that lookup returns for it.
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
		c.rdb.Set(ctx, key, unknownMark, unknownTTL)
	case err == nil:
		if raw, marshalErr := json.Marshal(verdict); marshalErr == nil {
			c.rdb.Set(ctx, key, raw, verdictTTL)
		}
	}
	return verdict, err
}
