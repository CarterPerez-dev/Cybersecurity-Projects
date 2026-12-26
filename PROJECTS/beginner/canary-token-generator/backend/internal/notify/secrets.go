// ©AngelaMos | 2026
// secrets.go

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
