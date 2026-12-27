// ©AngelaMos | 2026
// slot.go

package ratelimit

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const reservedSuffix = ":reserved"

type Slot struct {
	rdb  *redis.Client
	name string
}

func NewSlot(rdb *redis.Client, name string) *Slot {
	return &Slot{rdb: rdb, name: name}
}

func (s *Slot) Reserve(
	ctx context.Context,
	interval time.Duration,
) (wait time.Duration, err error) {
	key := s.name + reservedSuffix
	isFree, err := s.rdb.SetNX(ctx, key, "1", interval).Result()
	if err != nil {
		return 0, fmt.Errorf("reserve %s: %w", s.name, err)
	}
	if isFree {
		return 0, nil
	}
	left, err := s.rdb.PTTL(ctx, key).Result()
	if err != nil {
		return 0, fmt.Errorf("reserve %s: %w", s.name, err)
	}
	return max(left, time.Second), nil
}
