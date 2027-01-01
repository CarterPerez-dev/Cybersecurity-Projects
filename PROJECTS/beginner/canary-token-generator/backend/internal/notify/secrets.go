/*
©AngelaMos | 2026
secrets.go

Keeps bot tokens and webhook URLs out of errors and logs

Go puts the URL into the error of every request that fails, and WithoutURL takes
it out again. A receiver can repeat it in a reply, whole or in parts. So every
part of a bot token, a path or a query that has eight characters or more becomes
[hidden], as it was sent and decoded. Shorter parts and the host name stay.

Key exports:
  WithoutURL - The cause of an error, without the URL around it

Connects to:
  service.go - hides the secrets of a token in the error that it logs
  retry.go - hides the address that a reply came from
  sender.go (telegram), sender.go (webhook) - call WithoutURL()
*/

package notify

import (
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

const (
	partSeparators = "/?&=:"
	shortestSecret = 8
	hiddenText     = "[hidden]"
)

func WithoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

func withoutSecretsOf(info event.NotifyInfo, text string) string {
	text = withoutPartsOf(info.TelegramBot, text)
	if hook, err := url.Parse(info.WebhookURL); err == nil {
		text = withoutPartsOf(hook.RequestURI(), text)
	}
	return text
}

func withoutPartsOf(address, text string) string {
	if unescaped, err := url.PathUnescape(address); err == nil {
		address += "/" + unescaped
	}
	parts := strings.FieldsFunc(address, func(r rune) bool {
		return strings.ContainsRune(partSeparators, r)
	})
	slices.SortFunc(parts, func(a, b string) int { return len(b) - len(a) })
	for _, part := range parts {
		if len(part) >= shortestSecret {
			text = strings.ReplaceAll(text, part, hiddenText)
		}
	}
	return text
}
