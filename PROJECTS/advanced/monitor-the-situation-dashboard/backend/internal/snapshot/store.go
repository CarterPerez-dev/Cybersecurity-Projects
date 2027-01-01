/*
©AngelaMos | 2026
store.go

Keeps the last event of every topic in Redis

PutLatest replaces the event of a topic. The prices are a hash instead, in which
MergeSymbolMap sets the field of one symbol, so BTC does not replace ETH. No
key expires. GetAll returns all topics, except for a key without an event. It
has a second for all of them. If Redis stops answering on the way, that is an
error, or a part of the topics would look like all of them.

Key exports:
  Store, NewStore - Reads and writes the keys that begin with state:

Connects to:
  persister.go - writes the events
  handler.go - sends the result of GetAll() to the page
  redis.go - RedisDeadline() has the second
  main.go - calls Forget() for the prices if Coinbase is turned off
*/

package snapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/redis/go-redis/v9"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	keyPrefix       = "state:"
	scanCount       = 100
	wrongTypeMarker = "WRONGTYPE"
)

var errUnreadable = errors.New("no event under this key")

type Store struct {
	rdb *redis.Client
}

func NewStore(rdb *redis.Client) *Store { return &Store{rdb: rdb} }

func (s *Store) PutLatest(
	ctx context.Context,
	topic events.Topic,
	payload json.RawMessage,
) error {
	if err := s.rdb.Set(ctx, keyPrefix+string(topic), []byte(payload), 0).
		Err(); err != nil {
		return fmt.Errorf("redis set %s: %w", topic, err)
	}
	return nil
}

func (s *Store) Forget(ctx context.Context, topic events.Topic) error {
	if err := s.rdb.Del(ctx, keyPrefix+string(topic)).Err(); err != nil {
		return fmt.Errorf("redis del %s: %w", topic, err)
	}
	return nil
}

func (s *Store) MergeSymbolMap(
	ctx context.Context,
	topic events.Topic,
	symbol string,
	payload json.RawMessage,
) error {
	key := keyPrefix + string(topic)
	err := s.rdb.HSet(ctx, key, symbol, []byte(payload)).Err()
	if err == nil {
		return nil
	}
	if !isWrongType(err) {
		return fmt.Errorf("redis hset %s/%s: %w", topic, symbol, err)
	}
	if delErr := s.rdb.Del(ctx, key).Err(); delErr != nil {
		return fmt.Errorf("redis del legacy %s: %w", key, delErr)
	}
	if err := s.rdb.HSet(ctx, key, symbol, []byte(payload)).
		Err(); err != nil {
		return fmt.Errorf(
			"redis hset %s/%s after migration: %w",
			topic,
			symbol,
			err,
		)
	}
	return nil
}

func isWrongType(err error) bool {
	return err != nil && strings.Contains(err.Error(), wrongTypeMarker)
}

func (s *Store) GetAll(
	ctx context.Context,
) (map[string]json.RawMessage, error) {
	ctx, cancel := core.RedisDeadline(ctx)
	defer cancel()

	out := map[string]json.RawMessage{}
	var cursor uint64
	for {
		keys, next, err := s.rdb.Scan(ctx, cursor, keyPrefix+"*", scanCount).
			Result()
		if err != nil {
			return nil, fmt.Errorf("scan state: %w", err)
		}
		for _, k := range keys {
			val, err := s.readKey(ctx, k)
			if isUnreadable(err) {
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("read %s: %w", k, err)
			}
			out[k[len(keyPrefix):]] = val
		}
		if next == 0 {
			break
		}
		cursor = next
	}
	return out, nil
}

func isUnreadable(err error) bool {
	var answer redis.Error
	return errors.Is(err, errUnreadable) || errors.As(err, &answer)
}

func (s *Store) readKey(
	ctx context.Context,
	key string,
) (json.RawMessage, error) {
	t, err := s.rdb.Type(ctx, key).Result()
	if err != nil {
		return nil, err
	}
	switch t {
	case "string":
		v, err := s.rdb.Get(ctx, key).Bytes()
		if err != nil {
			return nil, err
		}
		return json.RawMessage(v), nil
	case "hash":
		fields, err := s.rdb.HGetAll(ctx, key).Result()
		if err != nil {
			return nil, err
		}
		m := make(map[string]json.RawMessage, len(fields))
		for k, v := range fields {
			m[k] = json.RawMessage(v)
		}
		merged, err := json.Marshal(m)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errUnreadable, err)
		}
		return merged, nil
	}
	return nil, fmt.Errorf("%w: type %q", errUnreadable, t)
}
