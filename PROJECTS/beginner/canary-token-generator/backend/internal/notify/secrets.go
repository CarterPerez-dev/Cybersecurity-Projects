/*
©AngelaMos | 2026
secrets.go

Keeps bot tokens, webhook URLs and view IDs out of errors and logs

Go puts the URL into the error of every request that fails, and WithoutURL takes
it out again. A receiver can repeat it in a reply, whole or in parts, and it can
send back the alert with the view ID in it. So every part of these becomes
[hidden], as it was sent and decoded. A part of eight characters or more is
hidden anywhere, a shorter one only where it is a word of its own, because "v1"
would tear "v1beta" to pieces. The host name stays, and so does a short name in
a query, such as "token".

Key exports:
  WithoutURL - The cause of an error, without the URL around it

Connects to:
  service.go - hides the secrets of a token in the error that it logs
  retry.go - hides the address that a reply came from
  sender.go (telegram), sender.go (webhook) - call WithoutURL()
*/

package notify

import (
	"cmp"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
)

const (
	partSeparators = "/?&=:"
	longPart       = 8
	hiddenText     = "[hidden]"

	latinWord   = `[0-9A-Za-z]+`
	foreignWord = `[^[:ascii:]]+`
	escaped     = `%[[:xdigit:]]{2}|\\u[[:xdigit:]]{4}|\\.`
	hostName    = latinWord + `(?:[.-]` + latinWord + `)*`
)

var (
	word        = regexp.MustCompile(latinWord + `|` + foreignWord)
	wordsInARow = regexp.MustCompile(
		escaped + `|` + hostName + `|` + foreignWord,
	)
)

func WithoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

func withoutSecretsOf(info event.NotifyInfo, text string) string {
	text = withoutPartsOf(&url.URL{Path: info.TelegramBot}, text)
	text = withoutPartsOf(&url.URL{Path: info.ViewID}, text)
	if hook, err := url.Parse(info.WebhookURL); err == nil {
		text = withoutPartsOf(hook, text)
	}
	return text
}

func withoutPartsOf(address *url.URL, text string) string {
	return withoutWordsOf(address, withoutLongPartsOf(address, text))
}

func withoutLongPartsOf(address *url.URL, text string) string {
	sent := address.RequestURI()
	if decoded, err := url.PathUnescape(sent); err == nil {
		sent += "/" + decoded
	}
	parts := strings.FieldsFunc(sent, func(r rune) bool {
		return strings.ContainsRune(partSeparators, r)
	})
	slices.SortFunc(parts, func(a, b string) int { return len(b) - len(a) })
	for _, part := range parts {
		if len(part) >= longPart {
			text = strings.ReplaceAll(text, part, hiddenText)
		}
	}
	return text
}

func withoutWordsOf(address *url.URL, text string) string {
	secret := address.Path
	for name, values := range address.Query() {
		for _, value := range values {
			secret += "/" + cmp.Or(value, name)
		}
	}
	words := word.FindAllString(secret, -1)
	hide := func(found string) string {
		if slices.Contains(words, found) {
			return hiddenText
		}
		return found
	}
	return wordsInARow.ReplaceAllStringFunc(text, func(row string) string {
		if row == address.Hostname() {
			return row
		}
		return word.ReplaceAllStringFunc(row, hide)
	})
}
