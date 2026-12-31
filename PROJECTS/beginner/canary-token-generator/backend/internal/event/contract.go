/*
©AngelaMos | 2026
contract.go

What the event package needs from the rest of the backend

The token package imports this one, so its Token cannot be used here. NotifyInfo
takes its place and has what an alert needs. TelegramBot, WebhookURL and ViewID
in it are secrets. A field for another one also has to go into withoutSecretsOf
(secrets.go), or a failed alert could write it to the log.

Key exports:
  NotifyInfo - A token as an alert sees it
  FindHit - Looks up what was hit, and returns no event if there is no token
  Store, TokenIncrementer, Notifier - Storage, hit counter and delivery

Connects to:
  contract.go (token) - Token.NotifyInfo() fills it in
  service.go - calls the three interfaces, and FindHit until it works
  repository.go, repository.go (token), service.go (notify) - implement them
*/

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

type FindHit func(ctx context.Context) (NotifyInfo, *Event, error)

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
