// ©AngelaMos | 2026
// disclosure.go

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

	// opParse is what net/url puts in Op when the URL itself is at fault.
	opParse = "parse"
)

var ErrUnreadableURL = errors.New(
	"the URL is invalid; khaos does not repeat it, because it may hold a credential",
)

// WithoutURL drops the URL net/http quotes in the text of a failed request. An
// operator may have put a credential in it, and these errors are recorded in the
// run's event log. The cause of a parse failure quotes a part of the URL as
// well, so that error is replaced whole.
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

// Redacted is a URL an operator gave, fit to be printed. It masks the user as
// well as the password, because some services take an access token as the user.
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
