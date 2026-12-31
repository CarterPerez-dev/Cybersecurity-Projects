/*
©AngelaMos | 2026
engine_test.go

Tests for the alert engine, from an event to the message about it

The rules come from memory and the messages end up in an inbox. The tests of
cooldowns use a Redis in a container or a client that cannot connect to one.

Tests:
  The rule, channel lookup or webhook of one user never delays another user
  A predicate that costs too much is stopped
  A cooldown mutes the same item, even one that keeps changing, but not the next
  Alerts go out while Redis is down or hangs, and none repeats once it is back
  A server that stops is not taken for a Redis that failed
  Alerts that arrive during a delivery are listed together, and at most 256 wait
  Messages are short enough for Discord and credit the providers the page credits
  An outage is reported with its extent or cause, and rules can use the extent
  A failure is retried unless it is permanent, and leaves a short cooldown

Connects to:
  engine.go, dispatcher.go, cooldown.go, message.go - the code under test
  testdb.go - starts Redis
*/

package alerts_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/cenkalti/backoff/v4"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/gdelt"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ioda"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/kev"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/outage"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const (
	attacker = "attacker"
	victim   = "victim"
	soon     = 2 * time.Second
)

type ruleStore struct {
	alerts.Repository
	rules []alerts.Rule

	mu    sync.Mutex
	fires []alerts.HistoryRow
}

func (r *ruleStore) ListAll(context.Context) ([]alerts.Rule, error) {
	return r.rules, nil
}

func (r *ruleStore) RecordFire(
	_ context.Context,
	h alerts.HistoryRow,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fires = append(r.fires, h)
	return nil
}

func (r *ruleStore) Fires() []alerts.HistoryRow {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]alerts.HistoryRow(nil), r.fires...)
}

type inbox struct {
	load func(ctx context.Context, userID string) error
	send func(ctx context.Context, channelID string) error

	mu       sync.Mutex
	messages map[string][]string
}

func (i *inbox) LoadChannels(
	ctx context.Context,
	userID string,
) ([]alerts.Channel, error) {
	if i.load != nil {
		if err := i.load(ctx, userID); err != nil {
			return nil, err
		}
	}
	return []alerts.Channel{{ID: userID, Type: "slack"}}, nil
}

func (i *inbox) SendAlert(
	ctx context.Context,
	ch alerts.Channel,
	message string,
) error {
	if i.send != nil {
		if err := i.send(ctx, ch.ID); err != nil {
			return err
		}
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.messages == nil {
		i.messages = map[string][]string{}
	}
	i.messages[ch.ID] = append(i.messages[ch.ID], message)
	return nil
}

func (i *inbox) Messages(channelID string) []string {
	i.mu.Lock()
	defer i.mu.Unlock()
	return slices.Clone(i.messages[channelID])
}

func (i *inbox) Received(channelID string) int {
	return len(i.Messages(channelID))
}

type noCooldown struct{}

func (noCooldown) TryAcquire(
	_ context.Context,
	keys []string,
	_ time.Duration,
) []string {
	return keys
}

func (noCooldown) Shorten(context.Context, []string, time.Duration) {}

func rule(userID string, topic events.Topic, predicate string) alerts.Rule {
	return alerts.Rule{
		ID:        fmt.Sprintf("%s-%s", userID, topic),
		UserID:    userID,
		Name:      userID,
		Topic:     string(topic),
		Predicate: predicate,
		Enabled:   true,
	}
}

func startEngine(
	t *testing.T,
	cfg alerts.EngineConfig,
) (*alerts.Engine, chan<- events.Event) {
	t.Helper()
	cfg.Logger = slog.New(slog.DiscardHandler)
	cfg.RetryInterval = 10 * time.Millisecond
	cfg.RetryWindow = 100 * time.Millisecond
	if cfg.Cooldowns == nil {
		cfg.Cooldowns = noCooldown{}
	}
	engine := alerts.NewEngine(cfg)

	loaded, cancelLoad := context.WithCancel(context.Background())
	cancelLoad()
	_ = engine.RefreshLoop(loaded)

	ctx, cancel := context.WithCancel(context.Background())
	in := make(chan events.Event, 64)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_ = alerts.NewDispatcher(in, engine, cfg.Logger).Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-stopped
	})
	return engine, in
}

func heartbeat() events.Event {
	return events.Event{
		Topic:   events.TopicHeartbeat,
		Payload: map[string]string{"ts": "2026-12-22T00:00:00Z"},
	}
}

type blockingValue struct {
	types.Int
	release <-chan struct{}
}

func (v blockingValue) Equal(ref.Val) ref.Val {
	<-v.release
	return types.False
}

func kevAdded() events.Event {
	return events.Event{
		Topic:   events.TopicKEVAdded,
		Payload: map[string]any{"cveID": "CVE-2026-0001"},
	}
}

func defaultRule(topic events.Topic) alerts.Rule {
	defaults := alerts.Defaults()
	i := slices.IndexFunc(defaults, func(def alerts.DefaultRuleSeed) bool {
		return def.Topic == string(topic)
	})
	r := rule(victim, topic, defaults[i].Predicate)
	r.CooldownSec = defaults[i].CooldownSec
	return r
}

const victimCredit = "\nSource: Ransomware.live, https://www.ransomware.live\n"

func posted(title string) events.Event {
	return events.Event{
		Topic:  events.TopicRansomwareVictim,
		Source: ransomware.Name,
		Payload: map[string]any{
			"post_title": title,
			"group_name": "lockbit",
			"discovered": "2026-12-22T00:00:00Z",
			"country":    "US",
		},
	}
}

func price(symbol string, change float64) events.Event {
	return events.Event{
		Topic: events.TopicCoinbasePrice,
		Payload: map[string]any{
			"symbol": symbol, "price": "60000", "change_pct_1h": change,
		},
	}
}

func evaluateAll(engine *alerts.Engine, evs ...events.Event) {
	for _, ev := range evs {
		engine.Evaluate(context.Background(), ev)
	}
	engine.Wait()
}

func nestedLoops(depth int) string {
	predicate := "false"
	for i := range depth {
		predicate = fmt.Sprintf(
			"[0,1,2,3,4,5,6,7,8,9].exists(v%d, %s)", i, predicate)
	}
	return predicate
}

func TestDispatcher_OneUsersRuleNeverDelaysAnotherUser(t *testing.T) {
	bigRegex := fmt.Sprintf(
		"event.ts.matches('(%s){1000}')", strings.Repeat("a", 1900))

	hangForAttacker := func(ctx context.Context, id string) error {
		if id == attacker {
			<-ctx.Done()
		}
		return ctx.Err()
	}

	cases := map[string]struct {
		predicate string
		events    int
		load      func(ctx context.Context, userID string) error
		send      func(ctx context.Context, channelID string) error
	}{
		"predicate that would run for hours": {
			predicate: nestedLoops(12),
			events:    1,
		},
		"regular expression that is slow to compile": {
			predicate: bigRegex,
			events:    20,
		},
		"predicate that nothing interrupts": {
			predicate: "event.slow == 1",
			events:    1,
		},
		"channel lookup that never returns": {
			events: 1,
			load:   hangForAttacker,
		},
		"webhook that never answers": {
			events: 1,
			send:   hangForAttacker,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			notifier := &inbox{load: tc.load, send: tc.send}
			_, in := startEngine(t, alerts.EngineConfig{
				Repo: &ruleStore{rules: []alerts.Rule{
					rule(attacker, events.TopicHeartbeat, tc.predicate),
					rule(victim, events.TopicKEVAdded, ""),
				}},
				Notifier: notifier,
				Loader:   notifier,
			})
			release := make(chan struct{})
			t.Cleanup(func() { close(release) })

			for range tc.events {
				in <- events.Event{
					Topic: events.TopicHeartbeat,
					Payload: map[string]any{
						"ts":   "2026-12-22T00:00:00Z",
						"slow": blockingValue{release: release},
					},
				}
			}
			in <- kevAdded()

			require.Eventually(t, func() bool {
				return notifier.Received(victim) == 1
			}, soon, 5*time.Millisecond)
		})
	}
}

func TestEngine_StopsAPredicateThatCostsTooMuch(t *testing.T) {
	zeros := "[" + strings.TrimSuffix(strings.Repeat("0,", 400), ",") + "]"
	notifier := &inbox{}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: &ruleStore{rules: []alerts.Rule{
			rule(attacker, events.TopicHeartbeat, fmt.Sprintf(
				"%s.all(a, %s.all(b, true))", zeros, zeros)),
			rule(victim, events.TopicHeartbeat, "[0,1].all(a, a < 2)"),
		}},
		Notifier: notifier,
		Loader:   notifier,
	})

	engine.Evaluate(context.Background(), heartbeat())
	engine.Wait()

	require.Equal(t, 1, notifier.Received(victim))
	require.Zero(t, notifier.Received(attacker))
}

func TestEngine_ACooldownMutesTheSameItemNotTheNextOne(t *testing.T) {
	rdb := testdb.Redis(t)
	everyEvent := func(topic events.Topic) alerts.Rule {
		r := rule(victim, topic, "")
		r.CooldownSec = 300
		return r
	}
	for _, tc := range []struct {
		rule     alerts.Rule
		payloads []map[string]any
	}{
		{defaultRule(events.TopicRansomwareVictim), []map[string]any{
			{"post_title": "Acme", "group_name": "play", "discovered": "1"},
			{"post_title": "Banco", "group_name": "play", "discovered": "1"},
			{"post_title": "Acme", "group_name": "akira", "discovered": "1"},
			{"post_title": "Acme", "group_name": "play", "discovered": "2"},
		}},
		{defaultRule(events.TopicCVENew), []map[string]any{
			{"CveID": "CVE-2017-0001", "CVSS": 9.8},
			{"CveID": "CVE-2026-9999", "CVSS": 10.0},
		}},
		{defaultRule(events.TopicEarthquake), []map[string]any{
			{"id": "us1", "properties": map[string]any{"mag": 7.1}},
			{"id": "us2", "properties": map[string]any{"mag": 6.6}},
		}},
		{defaultRule(events.TopicBGPHijack), []map[string]any{
			{"id": 7700001.0, "confidenceScore": 9.0},
			{"id": 7700002.0, "confidenceScore": 10.0},
		}},
		{everyEvent(events.TopicKEVAdded), []map[string]any{
			{"cveID": "CVE-2026-0001"},
			{"cveID": "CVE-2026-0002"},
		}},
		{everyEvent(events.TopicInternetOutage), []map[string]any{
			{"id": "out-1", "endDate": nil},
			{"id": "out-2", "endDate": nil},
			{"id": "out-1", "endDate": "2026-12-22T00:00:00Z"},
		}},
		{everyEvent(events.TopicGDELTSpike), []map[string]any{
			{"theme": "TERROR", "time": "2026-12-22T00:00:00Z"},
			{"theme": "ARMEDCONFLICT", "time": "2026-12-22T00:00:00Z"},
			{"theme": "TERROR", "time": "2026-12-22T00:15:00Z"},
		}},
		{everyEvent(events.TopicWikipediaITN), []map[string]any{
			{"id": "1", "slug": "London_Marathon", "text": "A record is set"},
			{"id": "2", "slug": "London_Marathon", "text": "A runner dies"},
		}},
	} {
		t.Run(tc.rule.Topic, func(t *testing.T) {
			require.NoError(t, rdb.FlushAll(t.Context()).Err())
			notifier := &inbox{}
			store := &ruleStore{rules: []alerts.Rule{tc.rule}}
			engine, _ := startEngine(t, alerts.EngineConfig{
				Repo: store, Notifier: notifier, Loader: notifier,
				Cooldowns: alerts.NewRedisCooldown(rdb),
			})

			for range 2 {
				for _, payload := range tc.payloads {
					engine.Evaluate(t.Context(), events.Event{
						Topic: events.Topic(tc.rule.Topic), Payload: payload,
					})
				}
				engine.Wait()
			}

			reported := []string{}
			for _, fire := range store.Fires() {
				require.EqualValues(t, []string{victim}, fire.DeliveredTo)
				reported = append(reported, string(fire.Payload))
			}
			require.Len(t, reported, len(tc.payloads))
			for i, payload := range tc.payloads {
				want, err := json.Marshal(payload)
				require.NoError(t, err)
				require.JSONEq(t, string(want), reported[i])
			}
		})
	}
}

func TestEngine_ACooldownCoversAHeadlineThatGetsAnotherArticle(t *testing.T) {
	everyHeadline := rule(victim, events.TopicWikipediaITN, "")
	everyHeadline.CooldownSec = 300
	notifier := &inbox{}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo:      &ruleStore{rules: []alerts.Rule{everyHeadline}},
		Notifier:  notifier,
		Loader:    notifier,
		Cooldowns: alerts.NewRedisCooldown(testdb.Redis(t)),
	})

	for _, slug := range []string{"October_attacks", "Houthi_attacks"} {
		evaluateAll(engine, events.Event{
			Topic: events.TopicWikipediaITN,
			Payload: map[string]any{
				"id": "1", "slug": slug, "text": "Airports are attacked",
			},
		})
	}
	require.Equal(t, 1, notifier.Received(victim))
}

func TestEngine_ACooldownCoversAValueThatKeepsChanging(t *testing.T) {
	rdb := testdb.Redis(t)
	anyDrop := rule(victim, events.TopicCoinbasePrice,
		"event.change_pct_1h <= -5.0")
	anyDrop.CooldownSec = 1800
	storm := defaultRule(events.TopicSpaceWeather)

	store, notifier := &ruleStore{
		rules: []alerts.Rule{anyDrop, storm},
	}, &inbox{}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: store, Notifier: notifier, Loader: notifier,
		Cooldowns: alerts.NewRedisCooldown(rdb),
	})
	for i := range 500 {
		drop := -5 - float64(i)/1000
		evaluateAll(engine,
			price("BTC-USD", drop),
			price("ETH-USD", drop),
			events.Event{
				Topic:   events.TopicSpaceWeather,
				Payload: map[string]any{"kp": 7 + float64(i)/1000},
			},
		)
	}

	require.LessOrEqual(t, notifier.Received(victim), 3)
	reported := map[string]bool{}
	for _, fire := range store.Fires() {
		var payload struct {
			Symbol string `json:"symbol"`
		}
		require.NoError(t, json.Unmarshal(fire.Payload, &payload))
		reported[payload.Symbol] = true
	}
	require.Len(t, store.Fires(), 3)
	require.Len(t, reported, 3)
}

func unsteadyRedis(opts redis.Options, down *atomic.Bool) *redis.Client {
	connect := redis.NewDialer(&opts)
	opts.Dialer = func(
		ctx context.Context,
		network, addr string,
	) (net.Conn, error) {
		if down.Load() {
			return nil, errors.New("connection refused")
		}
		return connect(ctx, network, addr)
	}
	return redis.NewClient(&opts)
}

func TestEngine_AlertsGoOutWhileRedisIsDown(t *testing.T) {
	const ticks, minute, hour = 200, time.Minute, time.Hour
	var down atomic.Bool
	down.Store(true)

	synctest.Test(t, func(t *testing.T) {
		rdb := unsteadyRedis(redis.Options{Addr: "127.0.0.1:6379"}, &down)
		defer rdb.Close()
		var refusal error
		notifier := &inbox{send: func(context.Context, string) error {
			return refusal
		}}
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo: &ruleStore{rules: []alerts.Rule{
				defaultRule(events.TopicEarthquake),
				defaultRule(events.TopicCVENew),
				defaultRule(events.TopicSpaceWeather),
			}},
			Notifier:  notifier,
			Loader:    notifier,
			Cooldowns: alerts.NewRedisCooldown(rdb),
		})
		storm := func() int {
			before := notifier.Received(victim)
			for range ticks {
				evaluateAll(engine, events.Event{
					Topic:   events.TopicSpaceWeather,
					Payload: map[string]any{"kp": 8.0},
				})
			}
			return notifier.Received(victim) - before
		}

		evaluateAll(engine,
			events.Event{
				Topic: events.TopicEarthquake,
				Payload: map[string]any{
					"id": "us1", "properties": map[string]any{"mag": 7.4},
				},
			},
			events.Event{
				Topic: events.TopicCVENew,
				Payload: map[string]any{
					"CveID": "CVE-2026-9999", "CVSS": 10.0,
				},
			},
		)
		require.Equal(t, 2, notifier.Received(victim))

		require.Equal(t, 1, storm())
		time.Sleep(hour - minute)
		require.Zero(t, storm())
		time.Sleep(minute)
		require.Equal(t, 1, storm())

		time.Sleep(hour)
		refusal = backoff.Permanent(errors.New("answered with status 404"))
		require.Zero(t, storm())
		refusal = nil
		require.Zero(t, storm())
		time.Sleep(minute)
		require.Equal(t, 1, storm())
	})
}

func TestEngine_RedisComingBackDoesNotRepeatAnAlert(t *testing.T) {
	opts, err := redis.ParseURL(testdb.RedisURL(t))
	require.NoError(t, err)
	var down atomic.Bool
	down.Store(true)
	rdb := unsteadyRedis(*opts, &down)
	defer rdb.Close()

	anyDrop := rule(victim, events.TopicCoinbasePrice, "")
	anyDrop.CooldownSec = 1800
	notifier := &inbox{}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo:      &ruleStore{rules: []alerts.Rule{anyDrop}},
		Notifier:  notifier,
		Loader:    notifier,
		Cooldowns: alerts.NewRedisCooldown(rdb),
	})

	evaluateAll(engine, price("BTC-USD", -6))
	require.Equal(t, 1, notifier.Received(victim))
	down.Store(false)
	evaluateAll(engine, price("BTC-USD", -6))
	require.Equal(t, 1, notifier.Received(victim))
	evaluateAll(engine, price("ETH-USD", -6))
	require.Equal(t, 2, notifier.Received(victim))

	require.EqualValues(t, 1, rdb.DBSize(t.Context()).Val())
}

func TestEngine_AnAlertDoesNotWaitLongForAHangingRedis(t *testing.T) {
	client, err := core.NewRedis(t.Context(),
		config.RedisConfig{URL: testdb.RedisURL(t)})
	require.NoError(t, err)
	defer client.Close()
	rdb := client.Client
	require.NoError(t,
		rdb.Do(t.Context(), "CLIENT", "PAUSE", 60_000, "WRITE").Err())
	defer rdb.Do(t.Context(), "CLIENT", "UNPAUSE")

	notifier := &inbox{}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: &ruleStore{rules: []alerts.Rule{
			defaultRule(events.TopicCoinbasePrice),
		}},
		Notifier:  notifier,
		Loader:    notifier,
		Cooldowns: alerts.NewRedisCooldown(rdb),
	})

	started := time.Now()
	evaluateAll(engine, price("BTC-USD", -6), price("BTC-USD", -7))

	require.Less(t, time.Since(started), 10*time.Second)
	require.Equal(t, 1, notifier.Received(victim))
}

func cooldownLeft(t *testing.T, rdb *redis.Client) time.Duration {
	t.Helper()
	keys, err := rdb.Keys(t.Context(), "alert_cooldown:*").Result()
	require.NoError(t, err)
	require.Len(t, keys, 1)
	return rdb.TTL(t.Context(), keys[0]).Val()
}

func TestEngine_AStopIsNotARedisFailure(t *testing.T) {
	rdb := testdb.Redis(t)
	for name, sentBefore := range map[string]bool{
		"alert on cooldown": true,
		"new alert":         false,
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, rdb.FlushAll(t.Context()).Err())
			ctx, stop := context.WithCancel(t.Context())
			defer stop()
			notifier := &inbox{send: func(ctx context.Context, _ string) error {
				return ctx.Err()
			}}
			store := &ruleStore{rules: []alerts.Rule{
				defaultRule(events.TopicCoinbasePrice),
			}}
			engine, _ := startEngine(t, alerts.EngineConfig{
				Repo: store, Notifier: notifier, Loader: notifier,
				Cooldowns: alerts.NewRedisCooldown(rdb),
			})
			if sentBefore {
				engine.Evaluate(ctx, price("BTC-USD", -6))
				engine.Wait()
			}

			notifier.load = func(context.Context, string) error {
				stop()
				return nil
			}
			engine.Evaluate(ctx, price("BTC-USD", -6))
			engine.Wait()

			fires := store.Fires()
			require.Len(t, fires, 1)
			require.Equal(t, sentBefore, len(fires[0].DeliveredTo) == 1)
			require.Equal(t, sentBefore, cooldownLeft(t, rdb) > time.Minute)
		})
	}
}

func TestEngine_OneMessageListsWhatArrivesDuringADelivery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		notifier := &inbox{send: func(context.Context, string) error {
			<-release
			return nil
		}}
		store := &ruleStore{rules: []alerts.Rule{
			defaultRule(events.TopicRansomwareVictim),
		}}
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo: store, Notifier: notifier, Loader: notifier,
		})

		for i := range 6 {
			engine.Evaluate(t.Context(), posted(fmt.Sprintf("Company %d", i)))
			synctest.Wait()
		}
		close(release)
		engine.Wait()

		messages := notifier.Messages(victim)
		require.Len(t, messages, 2)
		for _, message := range messages {
			require.Contains(t, message, victimCredit)
		}
		require.Contains(t, messages[0], "Company 0")
		for i := 1; i < 6; i++ {
			require.Contains(t, messages[1],
				fmt.Sprintf("Company %d | lockbit | US\n", i))
		}
		require.Len(t, store.Fires(), 6)
	})
}

func TestEngine_AnAlertCreditsTheProvidersThatThePageCredits(t *testing.T) {
	for _, tc := range []struct {
		topic          events.Topic
		source, credit string
	}{
		{
			events.TopicBGPHijack, cfradar.Name,
			"\nSource: Cloudflare Radar, https://radar.cloudflare.com\n",
		},
		{
			events.TopicInternetOutage, cfradar.Name,
			"\nSource: Cloudflare Radar, https://radar.cloudflare.com\n",
		},
		{
			events.TopicInternetOutage, ioda.Name,
			"\nSource: IODA, https://ioda.inetintel.cc.gatech.edu\n",
		},
		{
			events.TopicScanFirehose, dshield.Name,
			"\nSource: DShield, https://isc.sans.edu\n",
		},
		{
			events.TopicGDELTSpike, gdelt.Name,
			"\nSource: GDELT Project, https://www.gdeltproject.org\n",
		},
		{events.TopicRansomwareVictim, ransomware.Name, victimCredit},
		{
			events.TopicWikipediaITN, wikipedia.Name,
			"\nSource: Wikipedia, https://en.wikipedia.org\n",
		},
		{events.TopicKEVAdded, kev.Name, ""},
	} {
		notifier := &inbox{}
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo: &ruleStore{rules: []alerts.Rule{
				rule(victim, tc.topic, ""),
			}},
			Notifier: notifier, Loader: notifier,
		})
		evaluateAll(engine, events.Event{
			Topic: tc.topic, Source: tc.source, Payload: map[string]any{},
		})
		messages := notifier.Messages(victim)
		require.Len(t, messages, 1)
		require.Contains(t, messages[0], tc.credit, tc.source)
		require.Equal(t,
			tc.credit != "", strings.Contains(messages[0], "Source:"))
	}
}

func outageReported(o outage.Outage) events.Event {
	return events.Event{Topic: events.TopicInternetOutage, Payload: o}
}

func TestEngine_ReportsAnOutageWithItsExtentOrItsCause(t *testing.T) {
	started := time.Date(2026, 12, 9, 4, 20, 0, 0, time.UTC)
	notifier := &inbox{}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: &ruleStore{rules: []alerts.Rule{
			rule(victim, events.TopicInternetOutage, ""),
		}},
		Notifier: notifier, Loader: notifier,
	})

	evaluateAll(engine,
		outageReported(outage.Outage{
			ID: "ioda-PY", Locations: []string{"PY"}, StartDate: started,
			NetworksDownPct: 82,
		}),
		outageReported(outage.Outage{
			ID: "550", Locations: []string{"IQ"}, StartDate: started,
			Reason: "CABLE_CUT",
		}),
	)

	reported := strings.Join(notifier.Messages(victim), "\n")
	require.Contains(t, reported, "PY | 82 | 2026-12-09T04:20:00Z\n")
	require.Contains(t, reported, "IQ | CABLE_CUT | 2026-12-09T04:20:00Z\n")
}

func TestEngine_ARuleCanAskForTheExtentOfAnOutage(t *testing.T) {
	store, notifier := &ruleStore{rules: []alerts.Rule{
		rule(victim, events.TopicInternetOutage, "event.networksDownPct >= 50"),
	}}, &inbox{}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: store, Notifier: notifier, Loader: notifier,
	})

	evaluateAll(engine,
		outageReported(outage.Outage{ID: "partial", NetworksDownPct: 40}),
		outageReported(outage.Outage{ID: "severe", NetworksDownPct: 82}),
		outageReported(outage.Outage{ID: "extent unknown"}),
	)

	require.Len(t, store.Fires(), 1)
	require.Contains(t, string(store.Fires()[0].Payload), `"severe"`)
}

func TestEngine_MessagesStayShortEnoughForDiscord(t *testing.T) {
	const discordLimit, waiting = 2000, 100
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		notifier := &inbox{send: func(context.Context, string) error {
			<-release
			return nil
		}}
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo: &ruleStore{rules: []alerts.Rule{
				defaultRule(events.TopicRansomwareVictim),
			}},
			Notifier: notifier, Loader: notifier,
		})

		long := posted("Loquacious Ltd")
		long.Payload = map[string]any{
			"post_title": "Loquacious Ltd", "group_name": "lockbit",
			"description": strings.Repeat("all of their data ", 500),
		}
		engine.Evaluate(t.Context(), long)
		synctest.Wait()
		for i := range waiting {
			engine.Evaluate(t.Context(),
				posted(fmt.Sprintf("Société №%d", i)))
		}
		synctest.Wait()
		close(release)
		engine.Wait()

		messages := notifier.Messages(victim)
		require.Contains(t, messages[0], "Loquacious Ltd")
		for _, message := range messages {
			require.LessOrEqual(t,
				utf8.RuneCountInString(message), discordLimit)
			require.Contains(t, message, victimCredit)
		}
		require.Less(t, len(messages), 5)
		all := strings.Join(messages, "\n")
		for i := range waiting {
			require.Contains(t, all, fmt.Sprintf("Société №%d | ", i))
		}
	})
}

func TestEngine_BoundsTheAlertsWaitingForASlowChannel(t *testing.T) {
	const sending, waiting, offered = 1, 256, 800
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		notifier := &inbox{send: func(context.Context, string) error {
			<-release
			return nil
		}}
		store := &ruleStore{rules: []alerts.Rule{
			rule(victim, events.TopicRansomwareVictim, ""),
		}}
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo: store, Notifier: notifier, Loader: notifier,
		})

		for i := range offered {
			engine.Evaluate(t.Context(), posted(fmt.Sprintf("Company %d", i)))
			synctest.Wait()
		}
		close(release)
		engine.Wait()

		require.Len(t, store.Fires(), sending+waiting)
	})
}

func TestEngine_RetriesADeliveryThatFailsOnce(t *testing.T) {
	var attempts sync.Map
	notifier := &inbox{send: func(_ context.Context, id string) error {
		if _, again := attempts.LoadOrStore(id, true); !again {
			return errors.New("answered with status 503")
		}
		return nil
	}}
	store := &ruleStore{rules: []alerts.Rule{
		rule(victim, events.TopicKEVAdded, ""),
	}}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: store, Notifier: notifier, Loader: notifier,
	})

	engine.Evaluate(context.Background(), kevAdded())
	engine.Wait()

	require.Equal(t, 1, notifier.Received(victim))
	require.Len(t, store.Fires(), 1)
	require.EqualValues(t, []string{victim}, store.Fires()[0].DeliveredTo)
}

func TestEngine_DoesNotRetryAPermanentFailure(t *testing.T) {
	attempts := 0
	notifier := &inbox{send: func(context.Context, string) error {
		attempts++
		return backoff.Permanent(errors.New("answered with status 404"))
	}}
	store := &ruleStore{rules: []alerts.Rule{
		rule(victim, events.TopicKEVAdded, ""),
	}}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: store, Notifier: notifier, Loader: notifier,
	})

	engine.Evaluate(context.Background(), kevAdded())
	engine.Wait()

	require.Equal(t, 1, attempts)
	require.Len(t, store.Fires(), 1)
	require.JSONEq(t,
		`{"victim":"answered with status 404"}`,
		string(store.Fires()[0].DeliveryErrors))
}

func TestEngine_FailedDeliveryLeavesOnlyAShortCooldown(t *testing.T) {
	rdb := testdb.Redis(t)
	ctx := context.Background()
	storm := rule(victim, events.TopicSpaceWeather, "event.kp >= 7.0")
	storm.CooldownSec = 3600

	ttlAfter := func(sendErr error) time.Duration {
		require.NoError(t, rdb.FlushAll(ctx).Err())
		notifier := &inbox{send: func(context.Context, string) error {
			return sendErr
		}}
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo:      &ruleStore{rules: []alerts.Rule{storm}},
			Notifier:  notifier,
			Loader:    notifier,
			Cooldowns: alerts.NewRedisCooldown(rdb),
		})
		engine.Evaluate(ctx, events.Event{
			Topic:   events.TopicSpaceWeather,
			Payload: map[string]any{"kp": 8.0},
		})
		engine.Wait()
		return cooldownLeft(t, rdb)
	}

	require.LessOrEqual(t,
		ttlAfter(errors.New("answered with status 503")), 30*time.Second)
	require.Greater(t, ttlAfter(nil), 59*time.Minute)
}
