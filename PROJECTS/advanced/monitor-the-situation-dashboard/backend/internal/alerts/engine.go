// ©AngelaMos | 2026
// engine.go

package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/google/cel-go/cel"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
)

const (
	defaultReloadTick    = 30 * time.Second
	defaultRetryInterval = time.Second
	defaultRetryWindow   = 15 * time.Second
	failureCooldown      = 30 * time.Second
	settleTimeout        = 5 * time.Second
	maxSends             = 32
	maxSendsPerUser      = 4
)

// The credentials of a channel do not belong in here. The Notifier decrypts
// them only to send.
type Channel struct {
	ID     string
	UserID string
	Type   string
}

// A failed send is retried unless the error is a backoff.PermanentError.
type Notifier interface {
	SendAlert(ctx context.Context, ch Channel, message string) error
}

// The engine loads the channels for every delivery, also when all of them are
// on cooldown. So this has to be cheap.
type ChannelLoader interface {
	LoadChannels(ctx context.Context, userID string) ([]Channel, error)
}

type EngineConfig struct {
	Repo          Repository
	Notifier      Notifier
	Loader        ChannelLoader
	Cooldowns     CooldownStore
	Logger        *slog.Logger
	ReloadTick    time.Duration
	RetryInterval time.Duration
	RetryWindow   time.Duration
}

type Engine struct {
	repo          Repository
	notifier      Notifier
	loader        ChannelLoader
	cooldowns     CooldownStore
	logger        *slog.Logger
	reloadTick    time.Duration
	retryInterval time.Duration
	retryWindow   time.Duration
	rules         atomic.Pointer[ruleIndex]
	evaluations   *userQueue
	outbox        *outbox
	sendSlots     chan struct{}
}

type compiledRule struct {
	rule    Rule
	program cel.Program
}

type ruleIndex map[events.Topic]map[string][]compiledRule

func NewEngine(cfg EngineConfig) *Engine {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.ReloadTick <= 0 {
		cfg.ReloadTick = defaultReloadTick
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = defaultRetryInterval
	}
	if cfg.RetryWindow <= 0 {
		cfg.RetryWindow = defaultRetryWindow
	}
	e := &Engine{
		repo:          cfg.Repo,
		notifier:      cfg.Notifier,
		loader:        cfg.Loader,
		cooldowns:     cfg.Cooldowns,
		logger:        cfg.Logger,
		reloadTick:    cfg.ReloadTick,
		retryInterval: cfg.RetryInterval,
		retryWindow:   cfg.RetryWindow,
		evaluations:   newUserQueue(),
		sendSlots:     make(chan struct{}, maxSends),
	}
	e.outbox = newOutbox(e.deliver)
	e.rules.Store(&ruleIndex{})
	return e
}

// RefreshLoop reloads rules from the database periodically. Cheap — the
// table is small (one user × ~6 default rules). Hot path stays in-memory.
func (e *Engine) RefreshLoop(ctx context.Context) error {
	if err := e.reload(ctx); err != nil {
		e.logger.Warn("alerts: initial reload failed", "err", err)
	}
	t := time.NewTicker(e.reloadTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			if err := e.reload(ctx); err != nil {
				e.logger.Warn("alerts: reload failed", "err", err)
			}
		}
	}
}

func (e *Engine) reload(ctx context.Context) error {
	all, err := e.repo.ListAll(ctx)
	if err != nil {
		return err
	}
	index := ruleIndex{}
	for _, r := range all {
		program, err := compilePredicate(r.Predicate)
		if err != nil {
			e.logger.Warn("alerts: skipping rule with bad predicate",
				"rule_id", r.ID, "topic", r.Topic, "err", err)
			continue
		}
		topic := events.Topic(r.Topic)
		if index[topic] == nil {
			index[topic] = map[string][]compiledRule{}
		}
		index[topic][r.UserID] = append(
			index[topic][r.UserID],
			compiledRule{rule: r, program: program},
		)
	}
	e.rules.Store(&index)
	return nil
}

// Evaluate runs on the only dispatcher goroutine, so it must never wait for
// a rule or a delivery. Both run in the queue of the user who owns the rule.
func (e *Engine) Evaluate(ctx context.Context, ev events.Event) {
	owners := (*e.rules.Load())[ev.Topic]
	if len(owners) == 0 {
		return
	}

	payload, err := normalizePayload(ev.Payload)
	if err != nil {
		e.logger.Warn(
			"alerts: payload normalize failed",
			"topic",
			ev.Topic,
			"err",
			err,
		)
		return
	}

	for userID, rules := range owners {
		if !e.evaluations.submit(userID, func() {
			e.evaluateRules(ctx, rules, ev, payload)
		}) {
			e.logger.Warn("alerts: user queue full, event skipped",
				"user_id", userID, "topic", ev.Topic)
		}
	}
}

func (e *Engine) Wait() {
	e.evaluations.wait()
	e.outbox.wait()
}

func (e *Engine) evaluateRules(
	ctx context.Context,
	rules []compiledRule,
	ev events.Event,
	payload map[string]any,
) {
	for _, cr := range rules {
		if ctx.Err() != nil {
			return
		}
		match, err := evalPredicate(ctx, cr.program, payload)
		if err != nil {
			e.logger.Warn("alerts: predicate eval failed",
				"rule_id", cr.rule.ID, "topic", ev.Topic, "err", err)
			continue
		}
		if match && !e.outbox.put(ctx, newAlert(cr.rule, ev, payload)) {
			e.logger.Warn("alerts: user queue full, alert dropped",
				"rule_id", cr.rule.ID, "user_id", cr.rule.UserID)
		}
	}
}

func (e *Engine) deliver(ctx context.Context, batch []alert) {
	rule := batch[0].rule
	channels, err := e.loader.LoadChannels(ctx, rule.UserID)
	if err != nil {
		e.logger.Warn("alerts: load channels failed",
			"rule_id", rule.ID, "user_id", rule.UserID, "err", err)
		return
	}

	outcomes := make([]map[string]error, len(channels))
	for start := 0; start < len(channels); start += maxSendsPerUser {
		var sends sync.WaitGroup
		for i := start; i < min(start+maxSendsPerUser, len(channels)); i++ {
			sends.Go(func() {
				outcomes[i] = e.notify(ctx, channels[i], batch)
			})
		}
		sends.Wait()
	}

	recordCtx, cancelRecord := settling(ctx)
	defer cancelRecord()
	undelivered := []string{}
	for _, a := range batch {
		delivered := []string{}
		deliveryErrs := map[string]string{}
		for i, ch := range channels {
			outcome, due := outcomes[i][a.subject]
			switch {
			case !due:
			case outcome == nil:
				delivered = append(delivered, ch.ID)
			default:
				deliveryErrs[ch.ID] = outcome.Error()
				undelivered = append(undelivered, cooldownKey(a, ch))
			}
		}
		if len(delivered)+len(deliveryErrs) > 0 {
			e.record(recordCtx, a, delivered, deliveryErrs)
		}
	}

	// The full cooldown would also mute the next alert, although nobody saw
	// this one.
	cooldownCtx, cancelCooldown := settling(ctx)
	defer cancelCooldown()
	e.cooldowns.Shorten(cooldownCtx, undelivered, failureCooldown)
}

// What follows a delivery has to happen also when the server is stopping.
func settling(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
}

func (e *Engine) notify(
	ctx context.Context,
	ch Channel,
	batch []alert,
) map[string]error {
	outcomes := map[string]error{}
	for _, m := range compose(e.offCooldown(ctx, ch, batch)) {
		err := e.send(ctx, ch, m.text)
		if err != nil {
			e.logger.Warn("alerts: deliver failed",
				"rule_id", batch[0].rule.ID, "channel_type", ch.Type,
				"err", err)
		}
		for _, a := range m.alerts {
			outcomes[a.subject] = err
		}
	}
	return outcomes
}

func (e *Engine) offCooldown(
	ctx context.Context,
	ch Channel,
	batch []alert,
) []alert {
	keys := make([]string, 0, len(batch))
	for _, a := range batch {
		keys = append(keys, cooldownKey(a, ch))
	}
	acquired := e.cooldowns.TryAcquire(
		ctx,
		keys,
		time.Duration(batch[0].rule.CooldownSec)*time.Second,
	)
	due := make([]alert, 0, len(acquired))
	for i, a := range batch {
		if slices.Contains(acquired, keys[i]) {
			due = append(due, a)
		}
	}
	return due
}

func (e *Engine) send(
	ctx context.Context,
	ch Channel,
	message string,
) error {
	retry := backoff.NewExponentialBackOff(
		backoff.WithInitialInterval(e.retryInterval),
		backoff.WithMaxElapsedTime(e.retryWindow),
	)
	return backoff.Retry(func() error {
		select {
		case e.sendSlots <- struct{}{}:
			defer func() { <-e.sendSlots }()
		case <-ctx.Done():
			return ctx.Err()
		}
		return e.notifier.SendAlert(ctx, ch, message)
	}, backoff.WithContext(retry, ctx))
}

func (e *Engine) record(
	ctx context.Context,
	a alert,
	delivered []string,
	deliveryErrs map[string]string,
) {
	body, _ := json.Marshal(a.payload)
	errBody, _ := json.Marshal(deliveryErrs)
	if err := e.repo.RecordFire(ctx, HistoryRow{
		RuleID:         a.rule.ID,
		UserID:         a.rule.UserID,
		FiredAt:        time.Now().UTC(),
		Payload:        body,
		DeliveredTo:    delivered,
		DeliveryErrors: errBody,
	}); err != nil {
		e.logger.Warn("alerts: record fire failed",
			"rule_id", a.rule.ID, "err", err)
	}
}

func cooldownKey(a alert, ch Channel) string {
	return fmt.Sprintf("alert_cooldown:%s:%s:%s:%s",
		a.rule.ID, ch.Type, ch.ID, a.subject)
}

// normalizePayload turns whatever the bus carries (map[string]any,
// json.RawMessage, struct, ...) into a map suitable for CEL. CEL needs
// a map for field access syntax like `event.kp` to work.
func normalizePayload(p any) (map[string]any, error) {
	if p == nil {
		return map[string]any{}, nil
	}
	if m, ok := p.(map[string]any); ok {
		return m, nil
	}
	if raw, ok := p.(json.RawMessage); ok {
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, err
		}
		return out, nil
	}
	body, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}
