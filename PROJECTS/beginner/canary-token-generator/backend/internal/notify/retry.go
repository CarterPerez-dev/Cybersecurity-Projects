// ©AngelaMos | 2026
// retry.go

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

// ReadReply cuts a reply that ends early back to its last separator. What comes
// after it can be the first half of a secret, and withoutPartsOf finds only
// whole ones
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
