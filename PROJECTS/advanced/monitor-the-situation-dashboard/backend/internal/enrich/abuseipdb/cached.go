// ©AngelaMos | 2026
// cached.go

package abuseipdb

import (
	"github.com/redis/go-redis/v9"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich"
)

const cacheKeyPrefix = "aidb:lookup:"

type Cached = enrich.Cached[Verdict]

func NewCached(client *Client, rdb *redis.Client) *Cached {
	return enrich.NewCached(rdb, cacheKeyPrefix, client.Lookup, ErrUnknownIP)
}
