/*
©AngelaMos | 2026
disclosure.go

Keeps credentials in a URL out of what khaos prints and saves

An error from net/http has the URL in its text, and khaos writes the errors of
its probes into events.jsonl. If the URL could not even be parsed, the cause
quotes a part of it too, so that error is replaced as a whole. Redacted() masks
the user as well as the password, because some services take a token there. It
leaves the path alone, so a credential in the path stays visible.

Key exports:
  WithoutURL - An error without its URL, but with the same cause
  Redacted - A URL that shows no user, password, query or fragment

Connects to:
  http.go - uses both for every probe
  control.go, authority.go (experiment) - use both for requests of their own
  apikey.go, credential.go, emptykey.go - use Redacted() in their descriptions
*/

package probe

import (
	"errors"
	"fmt"
	"net/url"
)

const (
	errRequest = "%s: %w"

	masked        = "xxxxx"
	unreadableURL = "an address khaos cannot read"

	opParse = "parse"
)

var ErrUnreadableURL = errors.New(
	"the URL is invalid; khaos does not repeat it, because it may hold a credential",
)

func WithoutURL(err error) error {
	var failed *url.Error
	if !errors.As(err, &failed) {
		return err
	}
	if failed.Op == opParse {
		return ErrUnreadableURL
	}

	return fmt.Errorf(errRequest, failed.Op, failed.Err)
}

func Redacted(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return unreadableURL
	}

	if parsed.User != nil {
		parsed.User = url.User(masked)
	}
	if parsed.RawQuery != "" {
		parsed.RawQuery = masked
	}
	parsed.Fragment = ""

	return parsed.String()
}
