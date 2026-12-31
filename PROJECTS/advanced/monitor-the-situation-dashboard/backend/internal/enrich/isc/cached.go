/*
©AngelaMos | 2026
cached.go

Client of the Internet Storm Center that keeps its answers in Redis for a week

Connects to:
  cached.go (enrich) - keeps the answers
  client.go - Lookup() asks for the country
  main.go - creates it for the scan sources, no key is needed
*/

package isc

import (
	"github.com/redis/go-redis/v9"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/enrich"
)

const cacheKeyPrefix = "isc:lookup:"

type Cached = enrich.Cached[string]

func NewCached(client *Client, rdb *redis.Client) *Cached {
	return enrich.NewCached(rdb, cacheKeyPrefix, client.Lookup, ErrUnknownIP)
}
