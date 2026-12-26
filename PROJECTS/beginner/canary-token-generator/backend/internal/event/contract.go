// ©AngelaMos | 2026
// contract.go

package event

import "context"

type NotifyInfo struct {
	TokenID      string
	ViewID       string
	Type         string
	Memo         string
	AlertChannel string
	TelegramBot  string
	TelegramChat string
	WebhookURL   string
	Muted        bool
}

type Notifier interface {
	Notify(info NotifyInfo, evt *Event)
}

type TokenIncrementer interface {
	IncrementTriggerCount(ctx context.Context, id string) error
}

type Store interface {
	Insert(ctx context.Context, e *Event) error
	PruneToLimit(ctx context.Context, perTokenLimit int) (int64, error)
}
