/*
©AngelaMos | 2026
engine_test.go

Tests for the alert engine, from an event to the message about it

The rules come from memory and the messages end up in an inbox. The tests of
cooldowns use a Redis in a container or a client that cannot connect to one.

Tests:
  The rule, channel lookup or webhook of one user never delays another user
  An event that comes before the rules are loaded waits for them
  A rule that is added, changed or turned off counts within half a minute, and
    the old rules go on while Postgres is down
  When the backend stops, the last alerts have ten seconds to go out, and a
    Postgres that hangs holds up the end for five more
  The history has those that did not, also if they were still waiting
  A predicate that costs too much is stopped, and one that fails stops no other
  A cooldown mutes the same item, even one that keeps changing, but not the next
  It mutes no other channel and no other rule, and a rule can do without one
  Alerts go out while Redis is down or hangs, and none repeats, neither meanwhile
    nor once it is back
  A server that stops is not taken for a Redis that failed
  Alerts that arrive during a delivery are listed together, and at most 256 wait
  At most 256 events wait for a slow rule, and of a price only the last one waits
    for a slow channel
  At most 32 messages are on their way at once, and 4 of the same user
  A message names its item in one line, whatever it is about
  Messages are short enough for Discord and credit the providers the page credits
  An outage is reported with its extent or cause, and rules can use the extent
  A failure is retried for 15 seconds unless it is permanent, and leaves a short
    cooldown, but only for the channels that failed, with and without Redis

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
	"math"
	"net"
	"regexp"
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
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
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
	load func() error

	mu    sync.Mutex
	rules []alerts.Rule
	fires []alerts.HistoryRow
}

func (r *ruleStore) ListAll(context.Context) ([]alerts.Rule, error) {
	if r.load != nil {
		if err := r.load(); err != nil {
			return nil, err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rules, nil
}

func (r *ruleStore) Replace(rules []alerts.Rule) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rules = rules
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
	channels []alerts.Channel
	load     func(ctx context.Context, userID string) error
	send     func(ctx context.Context, channelID string) error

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
	if i.channels != nil {
		return i.channels, nil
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

func newEngine(cfg alerts.EngineConfig) *alerts.Engine {
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	cfg.RetryInterval = 10 * time.Millisecond
	cfg.RetryWindow = 100 * time.Millisecond
	if cfg.Cooldowns == nil {
		cfg.Cooldowns = noCooldown{}
	}
	return withItsRules(alerts.NewEngine(cfg))
}

func withItsRules(engine *alerts.Engine) *alerts.Engine {
	loadOnce, stop := context.WithCancel(context.Background())
	stop()
	_ = engine.RefreshLoop(loadOnce)
	return engine
}

func startEngine(
	t *testing.T,
	cfg alerts.EngineConfig,
) (*alerts.Engine, chan<- events.Event) {
	t.Helper()
	engine := newEngine(cfg)
	in := make(chan events.Event, 64)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		_ = alerts.NewDispatcher(in, engine).Run(context.Background())
	}()
	t.Cleanup(func() {
		close(in)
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

type slowValue struct {
	types.Int
	compare func()
}

func (v slowValue) Equal(ref.Val) ref.Val {
	v.compare()
	return types.False
}

func slowEvent(compare func()) events.Event {
	return events.Event{
		Topic: events.TopicHeartbeat,
		Payload: map[string]any{
			"ts":   "2026-12-22T00:00:00Z",
			"slow": slowValue{compare: compare},
		},
	}
}

func kevAdded() events.Event {
	return events.Event{
		Topic:   events.TopicKEVAdded,
		Payload: map[string]any{"cveID": "CVE-2026-0001"},
	}
}

func onlyEvent(ev events.Event) <-chan events.Event {
	in := make(chan events.Event, 1)
	in <- ev
	close(in)
	return in
}

func defaultRule(topic events.Topic) alerts.Rule {
	defaults := alerts.Defaults()
	i := slices.IndexFunc(defaults, func(def alerts.DefaultRuleSeed) bool {
		return def.Topic == string(topic)
	})
	return ruleFrom(defaults[i])
}

func ruleFrom(def alerts.DefaultRuleSeed) alerts.Rule {
	r := rule(victim, events.Topic(def.Topic), def.Predicate)
	r.CooldownSec = def.CooldownSec
	return r
}

func asSent(t *testing.T, topic events.Topic, item any) events.Event {
	t.Helper()
	payload, err := json.Marshal(item)
	require.NoError(t, err)
	return events.Event{Topic: topic, Payload: json.RawMessage(payload)}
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

func kp(index float64) events.Event {
	return events.Event{
		Topic: events.TopicSpaceWeather, Payload: map[string]any{"kp": index},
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

	cases := map[string]struct {
		predicate    string
		events       int
		lookupHangs  bool
		webhookHangs bool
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
		"channel lookup that never returns": {events: 1, lookupHangs: true},
		"webhook that never answers":        {events: 1, webhookHangs: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			release := make(chan struct{})
			hangForAttacker := func(_ context.Context, id string) error {
				if id == attacker {
					<-release
				}
				return nil
			}
			notifier := &inbox{}
			if tc.lookupHangs {
				notifier.load = hangForAttacker
			}
			if tc.webhookHangs {
				notifier.send = hangForAttacker
			}
			_, in := startEngine(t, alerts.EngineConfig{
				Repo: &ruleStore{rules: []alerts.Rule{
					rule(attacker, events.TopicHeartbeat, tc.predicate),
					rule(victim, events.TopicKEVAdded, ""),
				}},
				Notifier: notifier,
				Loader:   notifier,
			})
			t.Cleanup(func() { close(release) })

			for range tc.events {
				in <- slowEvent(func() { <-release })
			}
			in <- kevAdded()

			require.Eventually(t, func() bool {
				return notifier.Received(victim) == 1
			}, soon, 5*time.Millisecond)
		})
	}
}

func TestDispatcher_FinishesTheLastAlertsWhenTheBackendStops(t *testing.T) {
	hangs := func(ctx context.Context, _ string) error {
		<-ctx.Done()
		return ctx.Err()
	}
	for name, tc := range map[string]struct {
		channel  *inbox
		waits    time.Duration
		recorded []string
		logged   string
	}{
		"a slow webhook": {
			channel: webhook(5 * time.Second), waits: 5 * time.Second,
			recorded: []string{`{}`},
		},
		"a webhook that hangs": {
			channel: webhook(time.Hour), waits: 10 * time.Second,
			recorded: []string{`{"victim":"context canceled"}`},
			logged:   "gave up what was still unfinished",
		},
		"a Postgres that hangs": {
			channel: &inbox{load: hangs}, waits: 15 * time.Second,
			logged: "load channels failed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store := &ruleStore{rules: []alerts.Rule{
					rule(victim, events.TopicKEVAdded, ""),
				}}
				waited, logged := stopWithALastEvent(t, store, tc.channel)
				require.Equal(t, tc.waits, waited)
				require.Contains(t, logged, tc.logged)
				require.Equal(t, tc.logged == "", logged == "")
				var recorded []string
				for _, fire := range store.Fires() {
					recorded = append(recorded, string(fire.DeliveryErrors))
				}
				require.Equal(t, tc.recorded, recorded)
			})
		})
	}
}

func webhook(needs time.Duration) *inbox {
	return &inbox{
		load: func(ctx context.Context, _ string) error { return ctx.Err() },
		send: func(ctx context.Context, _ string) error {
			select {
			case <-time.After(needs):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}
}

func stopWithALastEvent(
	t *testing.T,
	store *ruleStore,
	channel *inbox,
) (waited time.Duration, logged string) {
	t.Helper()
	stopped, stop := context.WithCancel(t.Context())
	stop()
	var log strings.Builder

	started := time.Now()
	require.NoError(t, alerts.NewDispatcher(onlyEvent(kevAdded()),
		newEngine(alerts.EngineConfig{
			Repo: store, Notifier: channel, Loader: channel,
			Logger: slog.New(slog.NewTextHandler(&log, nil)),
		})).Run(stopped))
	return time.Since(started), log.String()
}

func TestDispatcher_RecordsTheAlertsThatWaitedForAHangingWebhook(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &ruleStore{}
		for _, id := range []string{"first", "second", "third"} {
			matching := rule(victim, events.TopicKEVAdded, "")
			matching.ID = id
			store.rules = append(store.rules, matching)
		}
		waited, _ := stopWithALastEvent(t, store, webhook(time.Hour))
		require.Equal(t, 10*time.Second, waited)

		recorded := map[string]string{}
		for _, fire := range store.Fires() {
			recorded[fire.RuleID] = string(fire.DeliveryErrors)
		}
		const failure = `{"victim":"context canceled"}`
		require.Equal(t, map[string]string{
			"first": failure, "second": failure, "third": failure,
		}, recorded)
	})
}

func TestDispatcher_AnEventWaitsUntilTheRulesAreLoaded(t *testing.T) {
	for name, tc := range map[string]struct {
		failedLoads int
		isEvaluated bool
	}{
		"the first load takes a while":            {0, true},
		"the first load fails":                    {1, true},
		"the backend stops before any load works": {math.MaxInt, false},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				notifier, loads := &inbox{}, 0
				engine := alerts.NewEngine(alerts.EngineConfig{
					Repo: &ruleStore{
						rules: []alerts.Rule{
							rule(victim, events.TopicKEVAdded, ""),
						},
						load: func() error {
							time.Sleep(time.Second)
							loads++
							if loads <= tc.failedLoads {
								return errors.New("connection refused")
							}
							return nil
						},
					},
					Notifier: notifier, Loader: notifier,
					Cooldowns: noCooldown{},
					Logger:    slog.New(slog.DiscardHandler),
				})
				var refresh sync.WaitGroup
				defer refresh.Wait()
				running, stop := context.WithTimeout(t.Context(), time.Hour)
				defer stop()
				refresh.Go(func() { _ = engine.RefreshLoop(running) })

				require.NoError(t, alerts.NewDispatcher(
					onlyEvent(kevAdded()), engine).Run(t.Context()))
				require.Equal(t, tc.isEvaluated, running.Err() == nil)
				require.Equal(t,
					tc.isEvaluated, notifier.Received(victim) == 1)
			})
		})
	}
}

func TestEngine_AChangeOfTheRulesCountsWithoutARestart(t *testing.T) {
	everyEntry := rule(victim, events.TopicKEVAdded, "")
	anotherEntry := rule(
		victim, events.TopicKEVAdded, "event.cveID == 'CVE-2026-0002'")
	synctest.Test(t, func(t *testing.T) {
		var isDown atomic.Bool
		store, notifier := &ruleStore{load: func() error {
			if isDown.Load() {
				return errors.New("connection refused")
			}
			return nil
		}}, &inbox{}
		engine := alerts.NewEngine(alerts.EngineConfig{
			Repo: store, Notifier: notifier, Loader: notifier,
			Cooldowns: noCooldown{},
			Logger:    slog.New(slog.DiscardHandler),
		})
		running, stop := context.WithCancel(t.Context())
		var refresh sync.WaitGroup
		defer refresh.Wait()
		defer stop()
		refresh.Go(func() { _ = engine.RefreshLoop(running) })

		for _, tc := range []struct {
			change             string
			rules              []alerts.Rule
			isDown, isReported bool
		}{
			{"no rule yet", nil, false, false},
			{"a new rule", []alerts.Rule{everyEntry}, false, true},
			{"another predicate", []alerts.Rule{anotherEntry}, false, false},
			{"the old one again", []alerts.Rule{everyEntry}, false, true},
			{"turned off while Postgres is down", nil, true, true},
			{"Postgres is back", nil, false, false},
		} {
			before := notifier.Received(victim)
			store.Replace(tc.rules)
			isDown.Store(tc.isDown)
			time.Sleep(31 * time.Second)
			synctest.Wait()
			evaluateAll(engine, kevAdded())
			require.Equal(t,
				tc.isReported, notifier.Received(victim) > before, tc.change)
		}
	})
}

func TestEngine_APredicateThatFailsStopsNoOtherRule(t *testing.T) {
	zeros := "[" + strings.TrimSuffix(strings.Repeat("0,", 400), ",") + "]"
	const works = "works"
	store, notifier := &ruleStore{}, &inbox{}
	for _, tc := range []struct{ id, predicate string }{
		{
			"costs too much",
			fmt.Sprintf("%s.all(a, %s.all(b, true))", zeros, zeros),
		},
		{"asks for a field that is not there", "event.time != ''"},
		{works, "[0,1].all(a, a < 2)"},
	} {
		next := rule(victim, events.TopicHeartbeat, tc.predicate)
		next.ID = tc.id
		store.rules = append(store.rules, next)
	}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: store, Notifier: notifier, Loader: notifier,
	})

	evaluateAll(engine, heartbeat())

	require.Len(t, store.Fires(), 1)
	require.Equal(t, works, store.Fires()[0].RuleID)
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

func TestEngine_EveryChannelGetsTheAlertOfEveryRuleOnce(t *testing.T) {
	notifier := &inbox{channels: []alerts.Channel{
		{ID: "team", Type: "slack"},
		{ID: "friends", Type: "slack"},
		{ID: "family", Type: "discord"},
		{ID: "club", Type: "discord"},
		{ID: "phone", Type: "telegram"},
	}}
	one, another := rule(victim, events.TopicKEVAdded, ""),
		rule(victim, events.TopicKEVAdded, "")
	another.ID = "another rule"
	one.CooldownSec, another.CooldownSec = 300, 300
	store := &ruleStore{rules: []alerts.Rule{one, another}}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: store, Notifier: notifier, Loader: notifier,
		Cooldowns: alerts.NewRedisCooldown(testdb.Redis(t)),
	})

	for range 2 {
		evaluateAll(engine, kevAdded())
	}

	everybody := []string{}
	for _, ch := range notifier.channels {
		require.Equal(t, len(store.rules), notifier.Received(ch.ID), ch.ID)
		everybody = append(everybody, ch.ID)
	}
	require.Len(t, store.Fires(), len(store.rules))
	reported := map[string][]string{}
	for _, fire := range store.Fires() {
		require.Equal(t, victim, fire.UserID)
		reported[fire.RuleID] = fire.DeliveredTo
	}
	require.Equal(t, map[string][]string{
		one.ID: everybody, another.ID: everybody,
	}, reported)
}

func TestEngine_ARuleWithoutACooldownReportsEveryEvent(t *testing.T) {
	refusal := backoff.Permanent(errors.New("answered with status 404"))
	notifier := &inbox{send: func(context.Context, string) error {
		return refusal
	}}
	engine, _ := startEngine(t, alerts.EngineConfig{
		Repo: &ruleStore{rules: []alerts.Rule{
			rule(victim, events.TopicKEVAdded, ""),
		}},
		Notifier:  notifier,
		Loader:    notifier,
		Cooldowns: alerts.NewRedisCooldown(testdb.Redis(t)),
	})

	evaluateAll(engine, kevAdded())
	refusal = nil
	for before := range 3 {
		require.Equal(t, before, notifier.Received(victim))
		evaluateAll(engine, kevAdded())
	}
	require.Equal(t, 3, notifier.Received(victim))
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
			kp(7+float64(i)/1000),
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

func cooldownsInMemory(t *testing.T) *alerts.RedisCooldown {
	t.Helper()
	gone := redis.NewClient(&redis.Options{})
	require.NoError(t, gone.Close())
	return alerts.NewRedisCooldown(gone)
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
				evaluateAll(engine, kp(8))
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

func TestEngine_WithoutRedisNoItemOfAListIsReportedTwice(t *testing.T) {
	memory := cooldownsInMemory(t)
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
			Cooldowns: memory,
		})
		posts := []events.Event{
			posted("Acme"), posted("Banco"), posted("Compagnie"),
		}
		for _, post := range posts {
			engine.Evaluate(t.Context(), post)
			synctest.Wait()
		}
		close(release)
		engine.Wait()
		evaluateAll(engine, posts...)

		const theFirst, aListOfTheOthers = 1, 1
		require.Len(t,
			notifier.Messages(victim), theFirst+aListOfTheOthers)
		require.Len(t, store.Fires(), len(posts))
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

func cooldownLeft(
	t *testing.T,
	rdb *redis.Client,
	channelID string,
) time.Duration {
	t.Helper()
	keys, err := rdb.Keys(
		t.Context(), "alert_cooldown:*:"+channelID+":*").Result()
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
			require.Equal(t,
				sentBefore, cooldownLeft(t, rdb, victim) > time.Minute)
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

func TestEngine_AMessageNamesTheItemInOneLineAndAsItIs(t *testing.T) {
	at := time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC)
	tonga := quake(7.1)
	tonga.Properties.Place = "Tonga"
	attack := hijack(9)
	attack.HijackerASN, attack.HijackerCountry = 64496, "RU"
	attack.Prefixes = []string{"192.0.2.0/24", "198.51.100.0/24"}
	items := map[events.Topic]struct {
		item any
		line string
	}{
		events.TopicBGPHijack: {
			attack, "64496 | RU | 192.0.2.0/24, 198.51.100.0/24 | 9",
		},
		events.TopicCoinbasePrice: {
			price("BTC-USD", -6).Payload, "BTC-USD | 60000 | -6",
		},
		events.TopicCVENew: {
			cve.Row{CveID: "CVE-2026-0001", Severity: "CRITICAL", CVSS: 9.8},
			"CVE-2026-0001 | CRITICAL | 9.8",
		},
		events.TopicEarthquake: {tonga, "7.1 | Tonga"},
		events.TopicGDELTSpike: {
			map[string]any{"theme": "TERROR", "time": at, "count": 120},
			"TERROR | 2026-12-22T00:00:00Z | 120",
		},
		events.TopicInternetOutage: {
			outage.Outage{
				Locations: []string{"PY"}, StartDate: at, NetworksDownPct: 82,
			},
			"PY | 82 | 2026-12-22T00:00:00Z",
		},
		events.TopicKEVAdded: {
			kev.Vulnerability{
				CveID: "CVE-2026-0001", VendorProject: "R&D", Product: "<R1>",
			},
			"CVE-2026-0001 | R&D | <R1>",
		},
		events.TopicRansomwareVictim: {
			ransomware.Victim{
				PostTitle: "Acme", GroupName: "lockbit", Country: "US",
			},
			"Acme | lockbit | US",
		},
		events.TopicWikipediaITN: {
			wikipedia.Headline{Text: "A record is set"}, "A record is set",
		},
	}
	aboutOneThing := []events.Topic{
		events.TopicHeartbeat, events.TopicISSPosition,
		events.TopicScanFirehose, events.TopicSpaceWeather,
	}
	for _, topic := range events.AllTopics() {
		if slices.Contains(aboutOneThing, topic) {
			continue
		}
		require.Contains(t, items, topic)
		notifier := &inbox{}
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo: &ruleStore{rules: []alerts.Rule{
				rule(victim, topic, ""),
			}},
			Notifier: notifier, Loader: notifier,
		})
		evaluateAll(engine, asSent(t, topic, items[topic].item))
		messages := notifier.Messages(victim)
		require.Len(t, messages, 1)
		require.Contains(t, messages[0], "\n\n"+items[topic].line+"\n\n{\n")
		require.NotContains(t, messages[0], `\u00`)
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

func lengthWithBackslashes(message string) int {
	punctuation := regexp.MustCompile(`[[:punct:]]`)
	return utf8.RuneCountInString(message) +
		len(punctuation.FindAllString(message, -1))
}

func TestEngine_MessagesStayShortEnoughForDiscord(t *testing.T) {
	const discordLimit, waiting = 2000, 100
	const brackets = "[({<*_~|`#>-+=.!\\>})]"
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
			"description": strings.Repeat(brackets, 500),
		}
		engine.Evaluate(t.Context(), long)
		synctest.Wait()
		for i := range waiting {
			engine.Evaluate(t.Context(),
				posted(fmt.Sprintf("Société №%d", i)+brackets))
		}
		synctest.Wait()
		close(release)
		engine.Wait()

		messages := notifier.Messages(victim)
		require.Contains(t, messages[0], "Loquacious Ltd")
		for _, message := range messages {
			require.LessOrEqual(t,
				lengthWithBackslashes(message), discordLimit)
			require.Contains(t, message, victimCredit)
		}
		require.Less(t, len(messages), 8)
		all := strings.Join(messages, "\n")
		for i := range waiting {
			require.Contains(t, all,
				fmt.Sprintf("Société №%d%s | ", i, brackets))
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

func TestEngine_BoundsTheEventsWaitingForASlowRule(t *testing.T) {
	const running, waiting, offered = 1, 256, 800
	synctest.Test(t, func(t *testing.T) {
		release, evaluated := make(chan struct{}), 0
		notifier := &inbox{}
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo: &ruleStore{rules: []alerts.Rule{
				rule(victim, events.TopicHeartbeat, "event.slow == 1"),
			}},
			Notifier: notifier, Loader: notifier,
		})

		for range offered {
			engine.Evaluate(t.Context(), slowEvent(func() {
				<-release
				evaluated++
			}))
			synctest.Wait()
		}
		close(release)
		engine.Wait()

		require.Equal(t, running+waiting, evaluated)
	})
}

func TestEngine_BoundsTheMessagesThatAreOnTheirWayAtOnce(t *testing.T) {
	const many = 40
	for name, tc := range map[string]struct{ users, channels, atOnce int }{
		"many users with a channel": {users: many, channels: 1, atOnce: 32},
		"a user with many channels": {users: 1, channels: many, atOnce: 4},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				release := make(chan struct{})
				var onTheirWay atomic.Int64
				notifier := &inbox{send: func(context.Context, string) error {
					onTheirWay.Add(1)
					<-release
					return nil
				}}
				for i := range tc.channels {
					notifier.channels = append(notifier.channels,
						alerts.Channel{ID: fmt.Sprint(i), Type: "slack"})
				}
				store := &ruleStore{}
				for i := range tc.users {
					store.rules = append(store.rules,
						rule(fmt.Sprint(i), events.TopicKEVAdded, ""))
				}
				engine, _ := startEngine(t, alerts.EngineConfig{
					Repo: store, Notifier: notifier, Loader: notifier,
				})

				engine.Evaluate(t.Context(), kevAdded())
				synctest.Wait()
				require.EqualValues(t, tc.atOnce, onTheirWay.Load())
				close(release)
				engine.Wait()
				require.EqualValues(t, many, onTheirWay.Load())
			})
		})
	}
}

func TestEngine_OnlyTheLastPriceWaitsForASlowChannel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		notifier := &inbox{send: func(context.Context, string) error {
			<-release
			return nil
		}}
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo: &ruleStore{rules: []alerts.Rule{
				rule(victim, events.TopicCoinbasePrice, ""),
			}},
			Notifier: notifier, Loader: notifier,
		})

		for _, change := range []float64{-5.1, -5.2, -5.3} {
			engine.Evaluate(t.Context(), price("BTC-USD", change))
			synctest.Wait()
		}
		close(release)
		engine.Wait()

		messages := notifier.Messages(victim)
		require.Len(t, messages, 2)
		require.Contains(t, messages[0], "-5.1")
		require.Contains(t, messages[1], "-5.3")
		require.NotContains(t, messages[1], "-5.2")
	})
}

func TestEngine_RetriesWithPausesForAQuarterOfAMinute(t *testing.T) {
	const tooMany = 100
	synctest.Test(t, func(t *testing.T) {
		attempts := 0
		notifier := &inbox{send: func(context.Context, string) error {
			attempts++
			if attempts == tooMany {
				return backoff.Permanent(errors.New("no pause"))
			}
			return errors.New("answered with status 503")
		}}
		engine := withItsRules(alerts.NewEngine(alerts.EngineConfig{
			Repo: &ruleStore{rules: []alerts.Rule{
				rule(victim, events.TopicKEVAdded, ""),
			}},
			Notifier: notifier, Loader: notifier, Cooldowns: noCooldown{},
			Logger: slog.New(slog.DiscardHandler),
		}))
		forADay, cancel := context.WithTimeout(t.Context(), 24*time.Hour)
		defer cancel()

		started := time.Now()
		engine.Evaluate(forADay, kevAdded())
		engine.Wait()
		require.Greater(t, time.Since(started), 5*time.Second)
		require.LessOrEqual(t, time.Since(started), 15*time.Second)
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

func onlyTheFamilyIsReached() *inbox {
	return &inbox{
		channels: []alerts.Channel{
			{ID: "team", Type: "slack"},
			{ID: "family", Type: "slack"},
			{ID: "friends", Type: "discord"},
		},
		send: func(_ context.Context, id string) error {
			if id == "family" {
				return nil
			}
			return errors.New("answered with status 503")
		},
	}
}

func TestEngine_OnlyAChannelThatFailedHasAShortCooldown(t *testing.T) {
	rdb := testdb.Redis(t)
	everyStorm := rule(victim, events.TopicSpaceWeather, "")
	for cooldown, afterAFailure := range map[time.Duration]time.Duration{
		time.Hour: 30 * time.Second, 20 * time.Second: 20 * time.Second,
	} {
		require.NoError(t, rdb.FlushAll(t.Context()).Err())
		everyStorm.CooldownSec = int(cooldown.Seconds())
		notifier := onlyTheFamilyIsReached()
		engine, _ := startEngine(t, alerts.EngineConfig{
			Repo:      &ruleStore{rules: []alerts.Rule{everyStorm}},
			Notifier:  notifier,
			Loader:    notifier,
			Cooldowns: alerts.NewRedisCooldown(rdb),
		})
		evaluateAll(engine, kp(8))

		for _, ch := range notifier.channels {
			left := cooldownLeft(t, rdb, ch.ID)
			if notifier.Received(ch.ID) == 0 {
				require.LessOrEqual(t, left, afterAFailure, ch.ID)
			} else {
				require.Greater(t, left, cooldown-time.Minute, ch.ID)
			}
		}
	}
}

func TestEngine_WithoutRedisOnlyAChannelThatFailedIsTriedAgainSoon(
	t *testing.T,
) {
	everyStorm := rule(victim, events.TopicSpaceWeather, "")
	for _, tc := range []struct {
		cooldown, wait        time.Duration
		team, family, friends int
	}{
		{time.Hour, 31 * time.Second, 1, 1, 1},
		{20 * time.Second, 21 * time.Second, 1, 2, 1},
	} {
		everyStorm.CooldownSec = int(tc.cooldown.Seconds())
		memory := cooldownsInMemory(t)
		synctest.Test(t, func(t *testing.T) {
			notifier := onlyTheFamilyIsReached()
			engine, _ := startEngine(t, alerts.EngineConfig{
				Repo:     &ruleStore{rules: []alerts.Rule{everyStorm}},
				Notifier: notifier, Loader: notifier,
				Cooldowns: memory,
			})
			evaluateAll(engine, kp(8))
			notifier.send = nil
			time.Sleep(tc.wait)
			evaluateAll(engine, kp(8))
			require.Equal(t, tc.team, notifier.Received("team"))
			require.Equal(t, tc.family, notifier.Received("family"))
			require.Equal(t, tc.friends, notifier.Received("friends"))
		})
	}
}
