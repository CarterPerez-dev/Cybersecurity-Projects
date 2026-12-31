/*
©AngelaMos | 2026
cached.go

GreyNoise client that keeps its answers in Redis for a week

Connects to:
  cached.go (enrich) - keeps the answers
  client.go - Lookup() asks GreyNoise
  main.go - creates it if there is a key, for the scan sources
*/

package greynoise

import (
	"github.com/redis/go-redis/v9"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich"
)

const cacheKeyPrefix = "gn:lookup:"

type Cached = enrich.Cached[Verdict]

func NewCached(client *Client, rdb *redis.Client) *Cached {
	return enrich.NewCached(rdb, cacheKeyPrefix, client.Lookup, ErrUnknownIP)
}
