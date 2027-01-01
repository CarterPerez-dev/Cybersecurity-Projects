/*
©AngelaMos | 2026
repository.go

SQL for the alert rules, the offered defaults and the history of alerts

Whoever changes or deletes a single rule has to pass the ID of its owner, so
nobody reaches the rules of somebody else. Update only writes the fields that
are given, so it does not undo what another tab changes at the same moment.
Whatever adds rules takes the row of the account first. So of two requests at
the same moment, the second one sees the rules of the first. SeedDefaults adds
every default rule that the account has not been offered before, and
RestoreDefaults every one that is missing. Both add none if they do not all fit,
and both note what the account has been offered. So a rule that its owner
removes stays away, also if it had come back on request.

Key exports:
  Repository, NewRepository - Interface of the store and its Postgres version
  ErrRuleLimit - Returned when an account would have more than 25 rules

Connects to:
  engine.go - loads the enabled rules of all users and records alerts
  handler.go - serves the rules and the history of one user
  service.go (auth) - seeds the defaults through a function that main.go sets
  database.go - InTransaction() runs what takes several statements
*/

package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/lib/pq"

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
	Create(ctx context.Context, r *Rule) error
	Update(
		ctx context.Context,
		id, userID string,
		changes UpdateRuleRequest,
	) (*Rule, error)
	Delete(ctx context.Context, id, userID string) error
	SeedDefaults(ctx context.Context, userID string) error
	RestoreDefaults(ctx context.Context, userID string) error
	RecordFire(ctx context.Context, h HistoryRow) error
	RecentHistory(
		ctx context.Context,
		userID string,
		limit int,
	) ([]HistoryRow, error)
}

type repository struct {
	db *sqlx.DB
}

func NewRepository(db *sqlx.DB) Repository {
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

func (r *repository) addRules(
	ctx context.Context,
	userID string,
	add func(tx core.DBTX) error,
) error {
	return core.InTransaction(ctx, r.db, func(tx core.DBTX) error {
		if _, err := tx.ExecContext(ctx, `
			SELECT FROM users WHERE id = $1 FOR NO KEY UPDATE`, userID,
		); err != nil {
			return fmt.Errorf("alerts lock account: %w", err)
		}
		return add(tx)
	})
}

func (r *repository) Create(ctx context.Context, rule *Rule) error {
	return r.addRules(ctx, rule.UserID, func(tx core.DBTX) error {
		return insertRule(ctx, tx, rule)
	})
}

func insertRule(ctx context.Context, tx core.DBTX, rule *Rule) error {
	if rule.ID == "" {
		rule.ID = uuid.New().String()
	}
	err := tx.GetContext(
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

func (r *repository) Update(
	ctx context.Context,
	id, userID string,
	changes UpdateRuleRequest,
) (*Rule, error) {
	var rule Rule
	err := r.db.GetContext(
		ctx,
		&rule,
		`
		UPDATE alert_rules
		   SET name         = COALESCE($3, name),
		       predicate    = COALESCE($4, predicate),
		       cooldown_sec = COALESCE($5, cooldown_sec),
		       enabled      = COALESCE($6, enabled),
		       updated_at   = NOW()
		 WHERE id = $1 AND user_id = $2
		RETURNING id, user_id, name, topic, predicate, cooldown_sec, enabled, created_at, updated_at`,
		id,
		userID,
		changes.Name,
		changes.Predicate,
		changes.CooldownSec,
		changes.Enabled,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("alerts update: %w", core.ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("alerts update: %w", err)
	}
	return &rule, nil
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
	return r.addDefaultsExcept(ctx, userID, `
		SELECT name FROM alert_rules WHERE user_id = $1
		 UNION
		SELECT name FROM alert_rule_seeds WHERE user_id = $1`)
}

func (r *repository) RestoreDefaults(
	ctx context.Context,
	userID string,
) error {
	return r.addDefaultsExcept(ctx, userID, `
		SELECT name FROM alert_rules WHERE user_id = $1`)
}

func (r *repository) addDefaultsExcept(
	ctx context.Context,
	userID, queryForNames string,
) error {
	return r.addRules(ctx, userID, func(tx core.DBTX) error {
		var leftOut []string
		if err := tx.SelectContext(
			ctx, &leftOut, queryForNames, userID,
		); err != nil {
			return fmt.Errorf("add default rules: %w", err)
		}
		offered := []string{}
		for _, def := range Defaults() {
			offered = append(offered, def.Name)
			if slices.Contains(leftOut, def.Name) {
				continue
			}
			if err := insertRule(ctx, tx, &Rule{
				UserID:      userID,
				Name:        def.Name,
				Topic:       def.Topic,
				Predicate:   def.Predicate,
				CooldownSec: def.CooldownSec,
				Enabled:     true,
			}); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO alert_rule_seeds (user_id, name)
			SELECT $1, unnest($2::text[])
			ON CONFLICT DO NOTHING`, userID, pq.Array(offered),
		); err != nil {
			return fmt.Errorf("note offered rules: %w", err)
		}
		return nil
	})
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
