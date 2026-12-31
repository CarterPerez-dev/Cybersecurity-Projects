/*
©AngelaMos | 2026
cached.go

AbuseIPDB client that keeps its answers in Redis for a week

Connects to:
  cached.go (enrich) - keeps the answers
  client.go - Lookup() asks AbuseIPDB
  main.go - creates it if there is a key, for the scan sources and the hijacks
*/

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
