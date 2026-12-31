/*
©AngelaMos | 2026
tle_store.go

Keeps the orbital elements of the ISS in Redis

Save stores them without an expiry, so they stay until there are newer ones.
Load returns them, and false if there are none. Only the tests call it so far.
The Slot in the store has Reserve, which says whether a download is due.

Key exports:
  TLEStore, NewTLEStore - Save(), Load() and Reserve()

Connects to:
  collector.go - reserves each download and saves the result
  client.go - TLE is the type of the elements
  slot.go - keeps the reservation in Redis
*/

package iss

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/redis/go-redis/v9"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ratelimit"
)

const tleKey = "iss:tle"

type TLEStore struct {
	*ratelimit.Slot
	rdb *redis.Client
}

func NewTLEStore(rdb *redis.Client) *TLEStore {
	return &TLEStore{Slot: ratelimit.NewSlot(rdb, tleKey), rdb: rdb}
}

func (s *TLEStore) Save(ctx context.Context, tle TLE) error {
	body, err := json.Marshal(tle)
	if err != nil {
		return fmt.Errorf("marshal tle: %w", err)
	}
	if err := s.rdb.Set(ctx, tleKey, body, 0).Err(); err != nil {
		return fmt.Errorf("save iss tle: %w", err)
	}
	return nil
}

func (s *TLEStore) Load(ctx context.Context) (TLE, bool, error) {
	body, err := s.rdb.Get(ctx, tleKey).Bytes()
	if errors.Is(err, redis.Nil) {
		return TLE{}, false, nil
	}
	if err != nil {
		return TLE{}, false, fmt.Errorf("load iss tle: %w", err)
	}
	var tle TLE
	if err := json.Unmarshal(body, &tle); err != nil {
		return TLE{}, false, fmt.Errorf("unmarshal tle: %w", err)
	}
	return tle, true, nil
}
