/*
©AngelaMos | 2026
service_test.go

Tests for the event service, with fakes around it and miniredis for the windows

expireBetweenCommands ends the window if a repeat takes a second Redis command.
It takes one today, so the hook only acts if somebody splits the Lua script.

Tests:
  The first hit alerts, but no repeat and no other address of the same /64
  A window always ends, and a lost alert shortens it to 30 seconds
  Without Redis or without a stored event the alert still goes out
  A muted token alerts nobody, and a client that hangs up is recorded
  Silenced sources are counted per token until the window ends
  The location is attached before the event is stored
  The retention loop prunes on a timer and ends with its context

Connects to:
  service.go - the code under test
  contract.go - the fakes implement its interfaces
*/

package event_test

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/geoip"
)

const testTokenID = "tokevtsvc001"

type fakeStore struct {
	mu             sync.Mutex
	inserted       []*event.Event
	insertErr      error
	pruneCount     int64
	pruneErr       error
	pruneLastLimit int
}

func (f *fakeStore) Insert(ctx context.Context, e *event.Event) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := errors.Join(ctx.Err(), f.insertErr); err != nil {
		return err
	}
	e.ID = int64(len(f.inserted) + 1)
	f.inserted = append(f.inserted, e)
	return nil
}

func (f *fakeStore) PruneToLimit(
	_ context.Context,
	perTokenLimit int,
) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruneLastLimit = perTokenLimit
	if f.pruneErr != nil {
		return 0, f.pruneErr
	}
	return f.pruneCount, nil
}

func (f *fakeStore) snapshot() []*event.Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*event.Event, len(f.inserted))
	copy(out, f.inserted)
	return out
}

type fakeIncrementer struct {
	mu    sync.Mutex
	calls []string
	err   error
}

func (f *fakeIncrementer) IncrementTriggerCount(
	_ context.Context,
	id string,
) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, id)
	return f.err
}

func (f *fakeIncrementer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

type fakeLookuper struct {
	mu     sync.Mutex
	called []string
	result geoip.Lookup
}

func (f *fakeLookuper) Lookup(ip string) geoip.Lookup {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.called = append(f.called, ip)
	return f.result
}

func (f *fakeLookuper) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.called))
	copy(out, f.called)
	return out
}

type fakeNotifier struct {
	mu    sync.Mutex
	calls []notifyCall
}

type notifyCall struct {
	info event.NotifyInfo
	evt  *event.Event
}

func (f *fakeNotifier) Notify(info event.NotifyInfo, evt *event.Event) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, notifyCall{info, evt})
}

func (f *fakeNotifier) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func setupRedis(t *testing.T) (*redis.Client, *miniredis.Miniredis) {
	t.Helper()
	mr, err := miniredis.Run()
	require.NoError(t, err)
	t.Cleanup(mr.Close)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() {
		if cErr := rdb.Close(); cErr != nil {
			t.Logf("redis close: %v", cErr)
		}
	})
	return rdb, mr
}

func sampleInfo() event.NotifyInfo {
	return event.NotifyInfo{
		TokenID:      testTokenID,
		ViewID:       "abcd-1234",
		Type:         "webbug",
		Memo:         "test",
		AlertChannel: "telegram",
		TelegramBot:  "bot",
		TelegramChat: "chat",
	}
}

func sampleEvent(ip string) *event.Event {
	return &event.Event{TokenID: testTokenID, SourceIP: ip}
}

func newSvc(
	t *testing.T,
	store event.Store,
	tokens event.TokenIncrementer,
	rdb *redis.Client,
	notifier event.Notifier,
) *event.Service {
	t.Helper()
	return event.NewService(store, tokens, rdb, notifier, event.ServiceConfig{
		DedupTTL: 15 * time.Minute,
		Logger:   slog.New(slog.NewTextHandler(testWriter{t}, nil)),
	})
}

func newSvcWithGeo(
	t *testing.T,
	store event.Store,
	tokens event.TokenIncrementer,
	rdb *redis.Client,
	geo geoip.Lookuper,
) *event.Service {
	t.Helper()
	return event.NewService(store, tokens, rdb, nil, event.ServiceConfig{
		DedupTTL: 15 * time.Minute,
		Logger:   slog.New(slog.NewTextHandler(testWriter{t}, nil)),
		GeoIP:    geo,
	})
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(
	p []byte,
) (int, error) {
	w.t.Log(string(p))
	return len(p), nil
}

func TestService_Record_InsertsEvent(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, inc, rdb, notifier)

	evt := sampleEvent("203.0.113.1")
	require.NoError(t, svc.Record(context.Background(), sampleInfo(), evt))

	inserted := store.snapshot()
	require.Len(t, inserted, 1)
	require.Equal(t, "203.0.113.1", inserted[0].SourceIP)
	require.NotZero(t, evt.ID, "Insert assigns ID")
}

func TestService_Record_IncrementsTriggerCount(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	svc := newSvc(t, store, inc, rdb, nil)

	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
	)
	require.Equal(t, 1, inc.callCount())
}

func TestService_Record_FirstTriggerNotifies(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, inc, rdb, notifier)

	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
	)
	require.Equal(t, 1, notifier.callCount())

	inserted := store.snapshot()
	require.Len(t, inserted, 1)
	require.Equal(
		t,
		event.NotifyPending,
		inserted[0].NotifyStatus,
		"notify.Service writes sent or failed once delivery ends",
	)
}

func TestService_Record_DuplicateMarksDeduped(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, mr := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, inc, rdb, notifier)

	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
	)
	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
	)

	require.Equal(t, 1, notifier.callCount(), "duplicate must not notify")

	inserted := store.snapshot()
	require.Len(t, inserted, 2, "both events still recorded")
	require.Equal(t, event.NotifyPending, inserted[0].NotifyStatus)
	require.Equal(t, event.NotifyDeduped, inserted[1].NotifyStatus)

	dedupKey := "dedup:trigger:" + testTokenID + ":203.0.113.1"
	val, err := mr.Get(dedupKey)
	require.NoError(t, err)
	require.Equal(t, "2", val, "INCR bumps counter")
}

func TestService_Record_DifferentIPsBothNotify(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, inc, rdb, notifier)

	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
	)
	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.2"),
		),
	)

	require.Equal(t, 2, notifier.callCount(), "different IPs each notify")
}

func TestService_Record_DedupTTLExpiry(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, mr := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := event.NewService(store, inc, rdb, notifier, event.ServiceConfig{
		DedupTTL: 1 * time.Second,
		Logger:   slog.New(slog.NewTextHandler(testWriter{t}, nil)),
	})

	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
	)
	mr.FastForward(2 * time.Second)
	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
	)

	require.Equal(
		t,
		2,
		notifier.callCount(),
		"after TTL expiry second trigger notifies again",
	)
}

type expireBetweenCommands struct {
	mr    *miniredis.Miniredis
	after time.Duration
	armed bool
	seen  int
}

func (h *expireBetweenCommands) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

func (h *expireBetweenCommands) ProcessPipelineHook(
	next redis.ProcessPipelineHook,
) redis.ProcessPipelineHook {
	return next
}

func (h *expireBetweenCommands) ProcessHook(
	next redis.ProcessHook,
) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		if h.armed {
			h.seen++
		}
		if h.seen == 2 {
			h.mr.FastForward(h.after)
		}
		return next(ctx, cmd)
	}
}

func TestService_Record_WindowAlwaysCloses(t *testing.T) {
	t.Parallel()
	const (
		window = 15 * time.Minute
		later  = 10 * 24 * time.Hour
		source = "203.0.113.1"
	)
	rdb, mr := setupRedis(t)
	hook := &expireBetweenCommands{mr: mr, after: window + time.Second}
	rdb.AddHook(hook)
	notifier := &fakeNotifier{}
	svc := newSvc(t, &fakeStore{}, &fakeIncrementer{}, rdb, notifier)
	hit := func() {
		require.NoError(t, svc.Record(
			context.Background(), sampleInfo(), sampleEvent(source),
		))
	}

	hit()
	hook.armed = true
	hit()
	hook.armed = false

	key := event.DedupKey(testTokenID, source)
	require.True(t, !mr.Exists(key) || mr.TTL(key) > 0,
		"a key without a TTL would mute this source for good")
	alerts := notifier.callCount()
	mr.FastForward(later)
	hit()
	require.Equal(t, alerts+1, notifier.callCount())
}

func TestService_DeliveryFailed_ShortensTheWindow(t *testing.T) {
	t.Parallel()
	const reopensAfter = 30 * time.Second
	rdb, mr := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, &fakeStore{}, &fakeIncrementer{}, rdb, notifier)
	hitFrom := func(source string) *event.Event {
		evt := sampleEvent(source)
		require.NoError(t, svc.Record(
			context.Background(), sampleInfo(), evt,
		))
		return evt
	}
	undelivered := hitFrom("203.0.113.1")
	hitFrom("203.0.113.2")
	require.Equal(t, 2, notifier.callCount())

	svc.DeliveryFailed(sampleInfo(), undelivered)

	hitFrom("203.0.113.1")
	require.Equal(t, 2, notifier.callCount(),
		"a receiver that stays broken must not get a job for every hit")
	mr.FastForward(reopensAfter + time.Second)
	hitFrom("203.0.113.2")
	require.Equal(t, 2, notifier.callCount(),
		"the source whose alert arrived stays silenced")
	hitFrom("203.0.113.1")
	require.Equal(t, 3, notifier.callCount(),
		"the operator has not heard of this source yet")
}

func TestService_DeliveryFailed_NeverLengthensTheWindow(t *testing.T) {
	t.Parallel()
	const window = 5 * time.Second
	rdb, mr := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := event.NewService(
		&fakeStore{},
		&fakeIncrementer{},
		rdb,
		notifier,
		event.ServiceConfig{DedupTTL: window},
	)
	evt := sampleEvent("203.0.113.1")
	require.NoError(t, svc.Record(context.Background(), sampleInfo(), evt))

	svc.DeliveryFailed(sampleInfo(), evt)

	require.Equal(
		t,
		window,
		mr.TTL(event.DedupKey(testTokenID, evt.SourceIP)),
	)
	mr.FastForward(window + time.Second)
	svc.DeliveryFailed(sampleInfo(), evt)
	require.False(t, mr.Exists(event.DedupKey(testTokenID, evt.SourceIP)),
		"a window that is over must not come back")
}

func TestService_Record_DedupKeyShape(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, mr := setupRedis(t)
	svc := newSvc(t, store, inc, rdb, nil)

	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.99"),
		),
	)

	keys := mr.Keys()
	require.Contains(t, keys, "dedup:trigger:"+testTokenID+":203.0.113.99")
}

func TestService_Record_RedisDownFailsOpen(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, mr := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, inc, rdb, notifier)

	mr.Close()
	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
	)
	require.Equal(t, 1, notifier.callCount(),
		"redis down → fail open → still notify so we don't miss alerts")
}

type hangingRedis struct{}

func (hangingRedis) DialHook(next redis.DialHook) redis.DialHook {
	return next
}

func (hangingRedis) ProcessPipelineHook(
	next redis.ProcessPipelineHook,
) redis.ProcessPipelineHook {
	return next
}

func (hangingRedis) ProcessHook(redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, _ redis.Cmder) error {
		<-ctx.Done()
		return ctx.Err()
	}
}

func TestService_Record_RedisThatHangsLeavesTimeForTheEvent(t *testing.T) {
	store := &fakeStore{}
	notifier := &fakeNotifier{}
	rdb, _ := setupRedis(t)
	rdb.AddHook(hangingRedis{})
	svc := newSvc(t, store, &fakeIncrementer{}, rdb, notifier)

	synctest.Test(t, func(t *testing.T) {
		require.NoError(t, svc.Record(
			context.Background(), sampleInfo(), sampleEvent("203.0.113.1"),
		))
	})

	require.Len(t, store.snapshot(), 1)
	require.Equal(t, 1, notifier.callCount())
}

func TestService_Record_AlertsWhenTheInsertFails(t *testing.T) {
	t.Parallel()
	insertErr := errors.New("db down")
	store := &fakeStore{insertErr: insertErr}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, inc, rdb, notifier)

	for range 2 {
		require.ErrorIs(
			t,
			svc.Record(
				context.Background(),
				sampleInfo(),
				sampleEvent("203.0.113.1"),
			),
			insertErr,
		)
	}

	require.Equal(t, 1, notifier.callCount(),
		"losing the row must not lose the alert, and the window still applies")
	alerted := notifier.calls[0].evt
	require.Zero(t, alerted.ID)
	require.WithinDuration(t, time.Now(), alerted.TriggeredAt, time.Minute)
	require.Equal(t, 2, inc.callCount(),
		"without a row, only the counter shows that the trap was touched")
}

func TestService_Record_OutlivesTheRequest(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	rdb, _ := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, &fakeIncrementer{}, rdb, notifier)
	hungUp, cancel := context.WithCancel(context.Background())
	cancel()

	for range 2 {
		require.NoError(
			t,
			svc.Record(hungUp, sampleInfo(), sampleEvent("203.0.113.1")),
		)
	}

	require.Len(t, store.snapshot(), 2)
	require.Equal(t, 1, notifier.callCount(),
		"a client that hangs up must not dodge the record or the window")
}

func TestService_Record_MutedTokenIsStoredWithoutAlert(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, inc, rdb, notifier)

	muted := sampleInfo()
	muted.Muted = true
	require.NoError(t, svc.Record(
		context.Background(), muted, sampleEvent("203.0.113.1"),
	))
	require.Equal(t, 0, notifier.callCount())
	require.Equal(t, 1, inc.callCount())
	require.Equal(t, event.NotifyMuted, store.snapshot()[0].NotifyStatus)

	require.NoError(t, svc.Record(
		context.Background(), sampleInfo(), sampleEvent("203.0.113.1"),
	))
	require.Equal(t, 1, notifier.callCount(),
		"a muted hit must not use up the dedup window")
}

func TestService_Record_IPv6NeighboursShareOneWindow(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	rdb, _ := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, &fakeIncrementer{}, rdb, notifier)

	for i := range 5 {
		evt := sampleEvent("2001:db8:0:1::" + strconv.Itoa(i+1))
		require.NoError(t, svc.Record(context.Background(), sampleInfo(), evt))
	}

	require.Equal(t, 1, notifier.callCount(),
		"one host can use every address of its /64")
	silenced, err := svc.CountActiveDedup(context.Background(), testTokenID)
	require.NoError(t, err)
	require.Equal(t, int64(1), silenced)
}

func TestService_Record_IncrementErrorDoesNotPropagate(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{err: errors.New("update failed")}
	rdb, _ := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, inc, rdb, notifier)

	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
		"increment failure is best-effort; record should still succeed",
	)
	require.Equal(t, 1, notifier.callCount())
}

func TestService_Record_NilNotifierNoCrash(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	svc := newSvc(t, store, inc, rdb, nil)

	require.NotPanics(t, func() {
		if err := svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		); err != nil {
			t.Logf("record: %v", err)
		}
	})
}

func TestService_Record_ConcurrentSafe(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	notifier := &fakeNotifier{}
	svc := newSvc(t, store, inc, rdb, notifier)

	const n = 20
	var wg sync.WaitGroup
	var notified atomic.Int32
	for i := range n {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ip := "203.0.113." + strconv.Itoa(i+1)
			if err := svc.Record(
				context.Background(),
				sampleInfo(),
				sampleEvent(ip),
			); err == nil {
				notified.Add(1)
			}
		}(i)
	}
	wg.Wait()
	require.Equal(t, int32(n), notified.Load())
	require.Equal(t, n, notifier.callCount())
}

func TestService_CountActiveDedup_NoKeysReturnsZero(t *testing.T) {
	t.Parallel()
	rdb, _ := setupRedis(t)
	svc := newSvc(t, &fakeStore{}, &fakeIncrementer{}, rdb, nil)

	n, err := svc.CountActiveDedup(context.Background(), testTokenID)
	require.NoError(t, err)
	require.Equal(t, int64(0), n)
}

func TestService_CountActiveDedup_FirstTriggerOnlyCountsZero(t *testing.T) {
	t.Parallel()
	rdb, _ := setupRedis(t)
	svc := newSvc(t, &fakeStore{}, &fakeIncrementer{}, rdb, nil)

	require.NoError(
		t,
		svc.Record(
			context.Background(),
			sampleInfo(),
			sampleEvent("203.0.113.1"),
		),
	)

	n, err := svc.CountActiveDedup(context.Background(), testTokenID)
	require.NoError(t, err)
	require.Equal(t, int64(0), n,
		"first trigger fires the notification; nothing silenced yet")
}

func TestService_CountActiveDedup_CountsSilencedAcrossIPs(t *testing.T) {
	t.Parallel()
	rdb, _ := setupRedis(t)
	svc := newSvc(t, &fakeStore{}, &fakeIncrementer{}, rdb, nil)

	for range 3 {
		require.NoError(
			t,
			svc.Record(
				context.Background(),
				sampleInfo(),
				sampleEvent("203.0.113.1"),
			),
		)
	}
	for range 5 {
		require.NoError(
			t,
			svc.Record(
				context.Background(),
				sampleInfo(),
				sampleEvent("203.0.113.2"),
			),
		)
	}

	n, err := svc.CountActiveDedup(context.Background(), testTokenID)
	require.NoError(t, err)
	require.Equal(t, int64(2), n,
		"two distinct IPs were silenced (203.0.113.1 and 203.0.113.2)")
}

func TestService_CountActiveDedup_ForgetsSourcesAfterTheWindow(t *testing.T) {
	t.Parallel()
	const window = 15 * time.Minute
	rdb, mr := setupRedis(t)
	svc := newSvc(t, &fakeStore{}, &fakeIncrementer{}, rdb, nil)
	silenced := func() int64 {
		n, err := svc.CountActiveDedup(context.Background(), testTokenID)
		require.NoError(t, err)
		return n
	}
	for range 2 {
		require.NoError(t, svc.Record(
			context.Background(), sampleInfo(), sampleEvent("203.0.113.1"),
		))
	}
	require.Equal(t, int64(1), silenced())

	mr.FastForward(window + time.Second)

	require.Zero(t, silenced())
}

func TestService_CountActiveDedup_IgnoresOtherTokens(t *testing.T) {
	t.Parallel()
	rdb, _ := setupRedis(t)
	svc := newSvc(t, &fakeStore{}, &fakeIncrementer{}, rdb, nil)

	for range 3 {
		require.NoError(
			t,
			svc.Record(
				context.Background(),
				sampleInfo(),
				sampleEvent("203.0.113.1"),
			),
		)
	}
	otherInfo := sampleInfo()
	otherInfo.TokenID = "tokother0001"
	for range 4 {
		require.NoError(
			t,
			svc.Record(
				context.Background(),
				otherInfo,
				&event.Event{TokenID: "tokother0001", SourceIP: "203.0.113.5"},
			),
		)
	}

	n, err := svc.CountActiveDedup(context.Background(), testTokenID)
	require.NoError(t, err)
	require.Equal(t, int64(1), n,
		"only this token's silenced IPs counted (one distinct IP)")
}

func TestService_CountActiveDedup_NilRedisReturnsZero(t *testing.T) {
	t.Parallel()
	svc := event.NewService(
		&fakeStore{},
		&fakeIncrementer{},
		nil,
		nil,
		event.ServiceConfig{
			DedupTTL: 15 * time.Minute,
			Logger:   slog.New(slog.NewTextHandler(testWriter{t}, nil)),
		},
	)
	n, err := svc.CountActiveDedup(context.Background(), testTokenID)
	require.NoError(t, err)
	require.Equal(t, int64(0), n)
}

func TestService_RunRetentionLoop_PrunesAtInterval(t *testing.T) {
	t.Parallel()
	store := &fakeStore{pruneCount: 5}
	rdb, _ := setupRedis(t)
	svc := newSvc(t, store, &fakeIncrementer{}, rdb, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		svc.RunRetentionLoop(ctx, 25*time.Millisecond, 100)
		close(done)
	}()

	require.Eventually(t, func() bool {
		store.mu.Lock()
		defer store.mu.Unlock()
		return store.pruneLastLimit == 100
	}, 1*time.Second, 5*time.Millisecond)

	cancel()
	<-done
}

func TestService_RunRetentionLoop_StopsOnContextCancel(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	rdb, _ := setupRedis(t)
	svc := newSvc(t, store, &fakeIncrementer{}, rdb, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		svc.RunRetentionLoop(ctx, 10*time.Millisecond, 50)
		close(done)
	}()

	time.Sleep(20 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("retention loop did not stop on cancel")
	}
}

func TestService_RunRetentionLoop_ContinuesOnPruneError(t *testing.T) {
	t.Parallel()
	store := &fakeStore{pruneErr: errors.New("db down")}
	rdb, _ := setupRedis(t)
	svc := newSvc(t, store, &fakeIncrementer{}, rdb, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		svc.RunRetentionLoop(ctx, 10*time.Millisecond, 50)
		close(done)
	}()

	time.Sleep(60 * time.Millisecond)
	cancel()
	<-done
}

func TestService_RunRetentionLoop_DisabledOnInvalidConfig(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	rdb, _ := setupRedis(t)
	svc := newSvc(t, store, &fakeIncrementer{}, rdb, nil)

	ctx := context.Background()
	done := make(chan struct{})
	go func() {
		svc.RunRetentionLoop(ctx, 0, 100)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal(
			"retention loop should have returned immediately on invalid interval",
		)
	}

	require.Equal(t, 0, store.pruneLastLimit)
}

func TestService_Record_EnrichesGeoBeforeInsert(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	geo := &fakeLookuper{result: geoip.Lookup{
		Country: "US", Region: "California", City: "Mountain View",
		ASN: 15169, ASNOrg: "Google LLC",
	}}
	svc := newSvcWithGeo(t, store, inc, rdb, geo)

	evt := sampleEvent("203.0.113.1")
	require.NoError(t, svc.Record(context.Background(), sampleInfo(), evt))

	require.Equal(t, []string{"203.0.113.1"}, geo.calls(),
		"Record must invoke Lookup exactly once with the event's source IP")

	inserted := store.snapshot()
	require.Len(t, inserted, 1)
	got := inserted[0]
	require.NotNil(t, got.GeoCountry)
	require.Equal(t, "US", *got.GeoCountry)
	require.NotNil(t, got.GeoCity)
	require.Equal(t, "Mountain View", *got.GeoCity)
	require.NotNil(t, got.GeoASN)
	require.Equal(t, 15169, *got.GeoASN)
}

func TestService_Record_NoGeoConfigured_LeavesGeoNil(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	svc := newSvc(t, store, inc, rdb, nil)

	evt := sampleEvent("203.0.113.1")
	require.NoError(t, svc.Record(context.Background(), sampleInfo(), evt))

	inserted := store.snapshot()
	require.Len(t, inserted, 1)
	require.Nil(t, inserted[0].GeoCountry)
	require.Nil(t, inserted[0].GeoCity)
	require.Nil(t, inserted[0].GeoASN)
}

func TestService_Record_EmptySourceIP_SkipsLookup(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	geo := &fakeLookuper{result: geoip.Lookup{Country: "ZZ"}}
	svc := newSvcWithGeo(t, store, inc, rdb, geo)

	evt := &event.Event{TokenID: testTokenID}
	require.NoError(t, svc.Record(context.Background(), sampleInfo(), evt))

	require.Empty(t, geo.calls(),
		"empty source IP must short-circuit the geo lookup "+
			"(no useful enrichment possible)")
	inserted := store.snapshot()
	require.Nil(t, inserted[0].GeoCountry)
}

func TestService_Record_NoGeoDatabase_LeavesGeoNil(t *testing.T) {
	t.Parallel()
	store := &fakeStore{}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	svc := newSvcWithGeo(t, store, inc, rdb, &geoip.Service{})

	evt := sampleEvent("203.0.113.1")
	require.NoError(t, svc.Record(context.Background(), sampleInfo(), evt))

	inserted := store.snapshot()
	require.Nil(t, inserted[0].GeoCountry)
}

func TestService_Record_GeoEnrichmentBestEffort_InsertErrorBubbles(
	t *testing.T,
) {
	t.Parallel()
	store := &fakeStore{insertErr: errors.New("db down")}
	inc := &fakeIncrementer{}
	rdb, _ := setupRedis(t)
	geo := &fakeLookuper{result: geoip.Lookup{Country: "US"}}
	svc := newSvcWithGeo(t, store, inc, rdb, geo)

	err := svc.Record(context.Background(), sampleInfo(),
		sampleEvent("203.0.113.1"))
	require.Error(t, err, "insert error path is unchanged by geo enrichment")
	require.Equal(t, []string{"203.0.113.1"}, geo.calls(),
		"enrichment runs even when insert later fails "+
			"(no upstream side-effect)")
}
