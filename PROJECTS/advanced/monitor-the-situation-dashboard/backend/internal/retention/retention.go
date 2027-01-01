// ©AngelaMos | 2026
// retention.go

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

// The events of the feeds are not in this list. They come in slowly, and they
// are the history that the dashboard is for.
var rules = []struct {
	age    time.Duration
	delete string
}{
	{expiredSessionAge, `DELETE FROM refresh_tokens WHERE expires_at < $1`},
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
