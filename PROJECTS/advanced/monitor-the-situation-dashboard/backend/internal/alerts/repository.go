/*
©AngelaMos | 2026
repository.go

SQL for the alert rules, the offered defaults and the history of alerts

Whoever reads, changes or deletes a single rule has to pass the ID of its
owner, so nobody reaches the rules of somebody else. SeedDefaults gives an
account every default rule that it has not been offered before.

Key exports:
  Repository, NewRepository - Interface of the store and its Postgres version
  ErrRuleLimit - Returned by Create when the account has 25 rules

Connects to:
  engine.go - loads the enabled rules of all users and records alerts
  handler.go - serves the rules and the history of one user
  service.go (auth) - seeds the defaults through a function that main.go sets
  database.go - DBTX runs the statements
*/

package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

const maxRulesPerUser = 25

var ErrRuleLimit = fmt.Errorf(
	"an account can have at most %d alert rules",
	maxRulesPerUser,
)

type Repository interface {
	ListAll(ctx context.Context) ([]Rule, error)
	ListByUser(ctx context.Context, userID string) ([]Rule, error)
	Get(ctx context.Context, id, userID string) (*Rule, error)
	Create(ctx context.Context, r *Rule) error
	Update(ctx context.Context, r *Rule) error
	Delete(ctx context.Context, id, userID string) error
	SeedDefaults(ctx context.Context, userID string) error
	RecordFire(ctx context.Context, h HistoryRow) error
	RecentHistory(
		ctx context.Context,
		userID string,
		limit int,
	) ([]HistoryRow, error)
}

type repository struct {
	db core.DBTX
}

func NewRepository(db core.DBTX) Repository {
	return &repository{db: db}
}

func (r *repository) ListAll(ctx context.Context) ([]Rule, error) {
	var rules []Rule
	err := r.db.SelectContext(ctx, &rules, `
		SELECT id, user_id, name, topic, predicate, cooldown_sec, enabled, created_at, updated_at
		  FROM alert_rules
		 WHERE enabled = true`)
	if err != nil {
		return nil, fmt.Errorf("alerts list all: %w", err)
	}
	return rules, nil
}

func (r *repository) ListByUser(
	ctx context.Context,
	userID string,
) ([]Rule, error) {
	var rules []Rule
	err := r.db.SelectContext(ctx, &rules, `
		SELECT id, user_id, name, topic, predicate, cooldown_sec, enabled, created_at, updated_at
		  FROM alert_rules
		 WHERE user_id = $1
		 ORDER BY topic, name`, userID)
	if err != nil {
		return nil, fmt.Errorf("alerts list user: %w", err)
	}
	return rules, nil
}

func (r *repository) Get(
	ctx context.Context,
	id, userID string,
) (*Rule, error) {
	var rule Rule
	err := r.db.GetContext(ctx, &rule, `
		SELECT id, user_id, name, topic, predicate, cooldown_sec, enabled, created_at, updated_at
		  FROM alert_rules
		 WHERE id = $1 AND user_id = $2`, id, userID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("alerts get: %w", core.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("alerts get: %w", err)
	}
	return &rule, nil
}

func (r *repository) Create(ctx context.Context, rule *Rule) error {
	if rule.ID == "" {
		rule.ID = uuid.New().String()
	}
	err := r.db.GetContext(
		ctx,
		&rule.CreatedAt,
		`
		INSERT INTO alert_rules (id, user_id, name, topic, predicate, cooldown_sec, enabled)
		SELECT $1, $2, $3, $4, $5, $6, $7
		 WHERE (SELECT count(*) FROM alert_rules WHERE user_id = $2) < $8
		RETURNING created_at`,
		rule.ID,
		rule.UserID,
		rule.Name,
		rule.Topic,
		rule.Predicate,
		rule.CooldownSec,
		rule.Enabled,
		maxRulesPerUser,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRuleLimit
	}
	if err != nil {
		return fmt.Errorf("alerts create: %w", err)
	}
	rule.UpdatedAt = rule.CreatedAt
	return nil
}

func (r *repository) Update(ctx context.Context, rule *Rule) error {
	res, err := r.db.ExecContext(
		ctx,
		`
		UPDATE alert_rules
		   SET name         = $3,
		       predicate    = $4,
		       cooldown_sec = $5,
		       enabled      = $6,
		       updated_at   = NOW()
		 WHERE id = $1 AND user_id = $2`,
		rule.ID,
		rule.UserID,
		rule.Name,
		rule.Predicate,
		rule.CooldownSec,
		rule.Enabled,
	)
	if err != nil {
		return fmt.Errorf("alerts update: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("alerts update: %w", err)
	}
	if rows == 0 {
		return fmt.Errorf("alerts update: %w", core.ErrNotFound)
	}
	return nil
}

func (r *repository) Delete(ctx context.Context, id, userID string) error {
	res, err := r.db.ExecContext(ctx,
		`DELETE FROM alert_rules WHERE id = $1 AND user_id = $2`, id, userID)
	if err != nil {
		return fmt.Errorf("alerts delete: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("alerts delete: %w", err)
	}
	if rows == 0 {
		return fmt.Errorf("alerts delete: %w", core.ErrNotFound)
	}
	return nil
}

func (r *repository) SeedDefaults(ctx context.Context, userID string) error {
	defaults, err := json.Marshal(Defaults())
	if err != nil {
		return fmt.Errorf("seed default rules: %w", err)
	}
	if _, err := r.db.ExecContext(ctx, `
		WITH defaults AS (
			SELECT *
			  FROM jsonb_to_recordset($2)
			       AS d (name text, topic text, predicate text, cooldown_sec int)
		), offered AS (
			INSERT INTO alert_rule_seeds (user_id, name)
			SELECT $1, name FROM defaults
			ON CONFLICT DO NOTHING
			RETURNING name
		)
		INSERT INTO alert_rules (user_id, name, topic, predicate, cooldown_sec)
		SELECT $1, name, topic, predicate, cooldown_sec
		  FROM defaults JOIN offered USING (name)`,
		userID, defaults,
	); err != nil {
		return fmt.Errorf("seed default rules: %w", err)
	}
	return nil
}

func (r *repository) RecordFire(ctx context.Context, h HistoryRow) error {
	if h.FiredAt.IsZero() {
		h.FiredAt = time.Now().UTC()
	}
	if len(h.Payload) == 0 {
		h.Payload = json.RawMessage("{}")
	}
	_, err := r.db.ExecContext(
		ctx,
		`
		INSERT INTO alert_history (rule_id, user_id, fired_at, payload, delivered_to, delivery_errors)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		h.RuleID,
		h.UserID,
		h.FiredAt,
		[]byte(h.Payload),
		h.DeliveredTo,
		[]byte(h.DeliveryErrors),
	)
	if err != nil {
		return fmt.Errorf("alerts record fire: %w", err)
	}
	return nil
}

func (r *repository) RecentHistory(
	ctx context.Context,
	userID string,
	limit int,
) ([]HistoryRow, error) {
	if limit <= 0 {
		limit = 50
	}
	rows := []HistoryRow{}
	err := r.db.SelectContext(ctx, &rows, `
		SELECT id, rule_id, user_id, fired_at, payload, delivered_to,
		       COALESCE(delivery_errors, '{}') AS delivery_errors
		  FROM alert_history
		 WHERE user_id = $1
		 ORDER BY fired_at DESC
		 LIMIT $2`, userID, limit)
	if err != nil {
		return nil, fmt.Errorf("alerts recent history: %w", err)
	}
	return rows, nil
}
