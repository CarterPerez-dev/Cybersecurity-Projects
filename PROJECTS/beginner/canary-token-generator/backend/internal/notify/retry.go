/*
©AngelaMos | 2026
retry.go

Decides which failed alerts are tried again, for both senders

A 5xx is worth another try, and so are 408, 425 and 429, after the wait that the
receiver asks for. Every other 3xx or 4xx is final. ReadReply takes at most 4 KB
of a reply. If the reply is longer or breaks off, it is cut back to its last
separator, because half a secret at the end would not be recognized.

Key exports:
  ClassifyHTTPFailure - Makes the error that tells the backoff what to do
  ReadReply - Reads the beginning of a reply

Connects to:
  sender.go (telegram), sender.go (webhook) - call both functions
  secrets.go - hides the address in the text of a reply
*/

package notify

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/cenkalti/backoff/v5"
)

const maxReplyBytes = 4096

func ReadReply(resp *http.Response) []byte {
	reply, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes))
	if err != nil || len(reply) == maxReplyBytes {
		reply = reply[:bytes.LastIndexAny(reply, partSeparators)+1]
	}
	if err != nil {
		reply = fmt.Appendf(reply, " (%v)", err)
	}
	return reply
}

func ClassifyHTTPFailure(
	apiErr error,
	resp *http.Response,
	reply []byte,
	retryAfter time.Duration,
) error {
	err := fmt.Errorf(
		"%w: status=%d body=%s",
		apiErr,
		resp.StatusCode,
		withoutPartsOf(resp.Request.URL.RequestURI(), string(reply)),
	)
	if isPermanentStatus(resp.StatusCode) {
		return backoff.Permanent(err)
	}
	if retryAfter > 0 {
		return fmt.Errorf(
			"%w: %w",
			err,
			&backoff.RetryAfterError{Duration: retryAfter},
		)
	}
	return err
}

func isPermanentStatus(status int) bool {
	switch status {
	case http.StatusRequestTimeout,
		http.StatusTooEarly,
		http.StatusTooManyRequests:
		return false
	}
	return status >= http.StatusMultipleChoices &&
		status < http.StatusInternalServerError
}
