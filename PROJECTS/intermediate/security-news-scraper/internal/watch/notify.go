/*
©AngelaMos | 2026
notify.go

Posts the stories that deserve an alert to a webhook

Slack reads text, Discord reads content, and other programs read items, so one
payload serves them all and these names have to stay. Discord refuses more than
2000 characters, so a long alert becomes several messages. A redirect counts as
a failure, because after most of them Go sends a GET, whose 200 would look like
a delivery. Whoever knows the address of a webhook can post to its channel.

Key exports:
  Notifier, WebhookNotifier - The interface, and the one for webhooks
  WithoutURL - Takes the address out of an error, before it reaches the log

Connects to:
  watch.go (watch) - calls Notify after a cycle with notable stories
  watch.go (cmd) - sets the address and Delivered, and calls WithoutURL
  report.go - has NotableItem, which is sent as items
*/

package watch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	notifyMaxStatus      = 300
	defaultNotifyTimeout = 15 * time.Second
	headerContentType    = "Content-Type"
	mimeJSON             = "application/json"
	discordContentLimit  = 2000
)

var slackEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

type Notifier interface {
	Notify(ctx context.Context, r Report) error
}

type WebhookNotifier struct {
	URL       string
	Client    *http.Client
	Delivered func([]NotableItem) error
}

type webhookPayload struct {
	Text    string        `json:"text"`
	Content string        `json:"content"`
	Items   []NotableItem `json:"items"`
}

func (w WebhookNotifier) Notify(ctx context.Context, r Report) error {
	for items := r.Notable; len(items) > 0; {
		n := messageLength(items)
		if err := w.post(ctx, items[:n]); err != nil {
			return err
		}
		if w.Delivered != nil {
			if err := w.Delivered(items[:n]); err != nil {
				return fmt.Errorf("notify: record delivery: %w", err)
			}
		}
		items = items[n:]
	}
	return nil
}

func messageLength(items []NotableItem) int {
	n := len(items)
	for n > 1 && len(summarize(items[:n])) > discordContentLimit {
		n--
	}
	return n
}

func (w WebhookNotifier) post(ctx context.Context, items []NotableItem) error {
	body, err := json.Marshal(buildPayload(items))
	if err != nil {
		return fmt.Errorf("notify: marshal: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("notify: new request: %w", WithoutURL(err))
	}
	req.Header.Set(headerContentType, mimeJSON)
	resp, err := w.client().Do(req)
	if err != nil {
		return fmt.Errorf("notify: post: %w", WithoutURL(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode >= notifyMaxStatus {
		return fmt.Errorf("notify: webhook returned %s", resp.Status)
	}
	return nil
}

func WithoutURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

func (w WebhookNotifier) client() *http.Client {
	client := http.Client{Timeout: defaultNotifyTimeout}
	if w.Client != nil {
		client = *w.Client
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client
}

func buildPayload(items []NotableItem) webhookPayload {
	summary := summarize(items)
	if len(summary) > discordContentLimit {
		summary = strings.ToValidUTF8(summary[:discordContentLimit], "")
	}
	return webhookPayload{Text: slackEscaper.Replace(summary), Content: summary, Items: items}
}

func summarize(items []NotableItem) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "nadezhda: %d notable %s\n", len(items), plural(len(items), "story", "stories"))
	for _, n := range items {
		tag := ""
		if n.IsKEV {
			tag = " [KEV]"
		}
		fmt.Fprintf(&sb, "- %s%s (%s)\n", n.Title, tag, n.URL)
	}
	return strings.TrimRight(sb.String(), "\n")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
