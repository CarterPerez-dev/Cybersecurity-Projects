/*
©AngelaMos | 2026
snapshot_test.go

Tests for the snapshot, from an event to the answer, with a Redis in a container

Tests:
  The last events of several topics are returned together
  Of a victim, only the fields that the page shows are sent
  Nobody waits for a Redis that hangs, and it has the last events afterwards
  An event that Redis refused is written later, unless a newer one has come
  A price without a symbol is ignored

Connects to:
  store.go, persister.go, handler.go - the code under test
  bus.go - delivers the events while Redis hangs
*/

package snapshot_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	tcredis "github.com/testcontainers/testcontainers-go/modules/redis"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/bus"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/snapshot"
)

func startRedis(t *testing.T) *redis.Client {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	c, err := tcredis.Run(ctx, "redis:7-alpine")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = c.Terminate(context.Background())
	})

	endpoint, err := c.Endpoint(ctx, "")
	require.NoError(t, err)
	rdb := redis.NewClient(&redis.Options{Addr: endpoint})
	t.Cleanup(func() { _ = rdb.Close() })

	return rdb
}

func TestStore_PutLatestAndGetAll(t *testing.T) {
	rdb := startRedis(t)
	store := snapshot.NewStore(rdb)

	ctx := context.Background()
	require.NoError(
		t,
		store.PutLatest(
			ctx,
			events.TopicHeartbeat,
			json.RawMessage(`{"ts":"2026-05-01T00:00:00Z"}`),
		),
	)
	require.NoError(
		t,
		store.PutLatest(
			ctx,
			events.TopicCVENew,
			json.RawMessage(`{"id":"CVE-2026-9999"}`),
		),
	)

	all, err := store.GetAll(ctx)
	require.NoError(t, err)
	require.Contains(t, all, string(events.TopicHeartbeat))
	require.Contains(t, all, string(events.TopicCVENew))

	var hb map[string]string
	require.NoError(t, json.Unmarshal(all[string(events.TopicHeartbeat)], &hb))
	require.Equal(t, "2026-05-01T00:00:00Z", hb["ts"])
}

func TestHandler_SendsOnlyWhatThePageShowsOfAVictim(t *testing.T) {
	const beat = `{"ts":"2026-12-26T14:15:00Z"}`
	store := snapshot.NewStore(startRedis(t))
	require.NoError(t, store.PutLatest(t.Context(),
		events.TopicHeartbeat, json.RawMessage(beat)))

	for stored, want := range map[string]string{
		`{"post_title":"Acme","group_name":"qilin","country":"US",
		  "discovered":"2026-12-26T14:13:16Z","activity":"Healthcare",
		  "website":"acme.example","description":"stolen files"}`: `{
			"heartbeat":` + beat + `,
			"ransomware_victim":{"post_title":"Acme","group_name":"qilin",
				"discovered":"2026-12-26T14:13:16Z","country":"US"}}`,
		`{"discovered":"yesterday"}`: `{"heartbeat":` + beat + `}`,
	} {
		require.NoError(t, store.PutLatest(t.Context(),
			events.TopicRansomwareVictim, json.RawMessage(stored)))
		w := httptest.NewRecorder()
		snapshot.NewHandler(store).ServeHTTP(w,
			httptest.NewRequest(http.MethodGet, "/v1/snapshot", nil))
		require.Equal(t, http.StatusOK, w.Code)
		require.JSONEq(t, `{"success":true,"data":`+want+`}`, w.Body.String())
	}
}

func startPersister(
	t *testing.T,
	store *snapshot.Store,
	log io.Writer,
) *snapshot.Persister {
	t.Helper()
	persister := snapshot.NewPersister(
		store, slog.New(slog.NewTextHandler(log, nil)))
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan error, 1)
	go func() { stopped <- persister.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.ErrorIs(t, <-stopped, context.Canceled)
	})
	return persister
}

func requireSnapshot(t *testing.T, store *snapshot.Store, want string) {
	t.Helper()
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		all, err := store.GetAll(t.Context())
		require.NoError(c, err)
		got, err := json.Marshal(all)
		require.NoError(c, err)
		require.JSONEq(c, want, string(got))
	}, 20*time.Second, 5*time.Millisecond)
}

func price(symbol string, dollars int) events.Event {
	return events.Event{
		Topic: events.TopicCoinbasePrice,
		Payload: json.RawMessage(
			fmt.Sprintf(`{"symbol":%q,"price":"%d"}`, symbol, dollars)),
	}
}

func TestPersister_NobodyWaitsForAHangingRedis(t *testing.T) {
	const moreThanAnyBuffer = 600
	rdb := startRedis(t)
	store := snapshot.NewStore(rdb)
	eventBus := bus.New(bus.Config{
		Persister: startPersister(t, store, io.Discard),
	})
	delivered := eventBus.Subscribe()
	go func() { _ = eventBus.Run(t.Context()) }()

	require.NoError(t,
		rdb.Do(t.Context(), "CLIENT", "PAUSE", 60_000, "WRITE").Err())
	for i := range moreThanAnyBuffer {
		for _, ev := range []events.Event{
			{
				Topic:   events.TopicISSPosition,
				Payload: map[string]int{"latitude": i},
			},
			price("BTC-USD", i),
			price("ETH-USD", i),
		} {
			eventBus.Emit(ev)
			select {
			case <-delivered:
			case <-time.After(3 * time.Second):
				t.Fatal("an event waits for Redis")
			}
		}
	}
	require.NoError(t, rdb.Do(t.Context(), "CLIENT", "UNPAUSE").Err())

	last := moreThanAnyBuffer - 1
	requireSnapshot(t, store, fmt.Sprintf(`{
		"iss_position": {"latitude": %d},
		"coinbase_price": {"BTC-USD": %s, "ETH-USD": %s}
	}`, last, price("BTC-USD", last).Payload, price("ETH-USD", last).Payload))
}

type heldLog struct {
	line   chan string
	resume chan struct{}
}

func (l heldLog) Write(line []byte) (int, error) {
	l.line <- string(line)
	<-l.resume
	return len(line), nil
}

func TestPersister_KeepsWhatRedisRefusedUnlessANewerEventCame(t *testing.T) {
	const maxMemory = "maxmemory"
	rdb := startRedis(t)
	store := snapshot.NewStore(rdb)
	for name, tc := range map[string]struct {
		next events.Topic
		want string
	}{
		"event of another topic": {
			next: events.TopicHeartbeat,
			want: `{"scan_firehose":{"n":1},"heartbeat":{"n":2}}`,
		},
		"newer event of the same topic": {
			next: events.TopicScanFirehose,
			want: `{"scan_firehose":{"n":2}}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, rdb.FlushAll(t.Context()).Err())
			log := heldLog{make(chan string), make(chan struct{})}
			persister := startPersister(t, store, log)

			require.NoError(t, rdb.ConfigSet(t.Context(), maxMemory, "1").Err())
			persister.Save(events.TopicScanFirehose, []byte(`{"n":1}`))
			require.Contains(t, <-log.line, events.TopicScanFirehose)
			persister.Save(tc.next, []byte(`{"n":2}`))
			require.NoError(t, rdb.ConfigSet(t.Context(), maxMemory, "0").Err())
			close(log.resume)

			requireSnapshot(t, store, tc.want)
		})
	}
}

func TestPersister_IgnoresAPriceWithoutASymbol(t *testing.T) {
	store := snapshot.NewStore(startRedis(t))
	persister := startPersister(t, store, io.Discard)

	persister.Save(events.TopicCoinbasePrice, []byte(`{"price":"1"}`))
	persister.Save(events.TopicHeartbeat, []byte(`{"n":1}`))

	requireSnapshot(t, store, `{"heartbeat":{"n":1}}`)
}
