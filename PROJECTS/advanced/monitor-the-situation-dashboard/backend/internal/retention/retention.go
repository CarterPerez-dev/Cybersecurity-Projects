/*
©AngelaMos | 2026
retention.go

Deletes old rows, when the backend starts and then every hour

Minute bars, scan snapshots, the article counts of GDELT and the history of
alerts go after 90 days, refresh tokens a day after they expire. A revoked one
stays until all tokens of its session have expired, because it is what says that
the session is over. The events of the feeds stay, such as CVEs, outages and
earthquakes. If a KEV entry were deleted, the next poll would announce it as a
new one. If a statement fails, the error is logged and the next one runs.

Key exports:
  Run - Deletes and waits in turn until its context is cancelled

Connects to:
  repo.go - those of coinbase, dshield and gdelt write three of the tables
  repository.go - those of auth and alerts write the tokens and the history
  main.go - runs it next to the collectors
*/

package retention

import (
	"context"
	"log/slog"
	"time"

	"github.com/jmoiron/sqlx"
)

const (
	interval          = time.Hour
	expiredSessionAge = 24 * time.Hour
	historyAge        = 90 * 24 * time.Hour
)

var rules = []struct {
	age    time.Duration
	delete string
}{
	{expiredSessionAge, `
		DELETE FROM refresh_tokens old
		 WHERE expires_at < $1
		   AND (revoked_at IS NULL OR NOT EXISTS (
			SELECT 1 FROM refresh_tokens
			 WHERE family_id = old.family_id AND expires_at >= $1))`},
	{historyAge, `DELETE FROM alert_history WHERE fired_at < $1`},
	{historyAge, `DELETE FROM btc_eth_minute WHERE minute < $1`},
	{historyAge, `DELETE FROM dshield_snapshots WHERE ts < $1`},
	{historyAge, `DELETE FROM gdelt_counts WHERE file_time < $1`},
}

func Run(ctx context.Context, db *sqlx.DB, logger *slog.Logger) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		for _, rule := range rules {
			if _, err := db.ExecContext(
				ctx, rule.delete, time.Now().Add(-rule.age),
			); err != nil {
				logger.Warn("retention", "statement", rule.delete, "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
