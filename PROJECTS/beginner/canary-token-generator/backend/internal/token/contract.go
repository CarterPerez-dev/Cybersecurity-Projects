/*
©AngelaMos | 2026
contract.go

What every token type has to do, and what it hands back

Generate makes what somebody plants, and Trigger turns a hit into an event and
an answer. Kind says which fields of an artifact are set. NotifyInfo is all that
an alert can tell about a token. It leaves out the manage ID, which can delete
the token, because more people read an alert than have created the token.

Key exports:
  Generator - Implemented once for every token type
  Artifact, ArtifactKind, TriggerResponse - What is planted, and what a hit gets
  Token.NotifyInfo - The token as the event package and the senders get it

Connects to:
  generator.go (generators) - repeats the types for the generators
  service.go, handler.go - call Generate() and Trigger()
  main.go (canary) - passes NotifyInfo() on with every event
*/

package token

import (
	"context"
	"net/http"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

type ArtifactKind string

const (
	KindURL              ArtifactKind = "url"
	KindFile             ArtifactKind = "file"
	KindText             ArtifactKind = "text"
	KindConnectionString ArtifactKind = "connection_string"
)

type Artifact struct {
	Kind             ArtifactKind
	URL              string
	Filename         string
	Content          []byte
	ContentType      string
	ConnectionString string
	DestinationURL   string
}

type TriggerResponse struct {
	StatusCode   int
	ContentType  string
	Body         []byte
	RedirectURL  string
	ExtraHeaders map[string]string
}

type Generator interface {
	Type() Type
	Generate(
		ctx context.Context,
		t *Token,
		baseURL string,
	) (Artifact, error)
	Trigger(
		ctx context.Context,
		t *Token,
		r *http.Request,
	) (*event.Event, *TriggerResponse, error)
}

func (t *Token) NotifyInfo() event.NotifyInfo {
	return event.NotifyInfo{
		TokenID:      t.ID,
		ViewID:       t.ViewID,
		Type:         string(t.Type),
		Memo:         t.Memo,
		AlertChannel: string(t.AlertChannel),
		TelegramBot:  derefString(t.TelegramBot),
		TelegramChat: derefString(t.TelegramChat),
		WebhookURL:   derefString(t.WebhookURL),
		Muted:        !t.Enabled,
	}
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
