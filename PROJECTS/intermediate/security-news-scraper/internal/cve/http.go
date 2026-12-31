/*
©AngelaMos | 2026
http.go

Requests and errors that the three CVE clients share

getJSON makes one request and reads up to 32 MiB. retriable tells cvelist.go
when another one makes sense: after a broken connection, a 429, a server error,
or any refusal with a Retry-After. After a timeout, or a complete answer that is
something else, the next one would be the same.

Key exports:
  TimedOut - Whether nothing arrived in time
  NeedsBreak - Whether the source wants a break of more than a minute

Connects to:
  cvelist.go, kev.go, epss.go - call getJSON
  enrich.go (enrich) - asks TimedOut and NeedsBreak whether to go on
  fetch.go - RetryAfter reads the header
*/

package cve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/time/rate"

	"github.com/CarterPerez-dev/nadezhda/internal/fetch"
)

const (
	headerAccept = "Accept"
	acceptJSON   = "application/json"
	maxJSONMiB   = 32
	maxJSONBytes = maxJSONMiB << 20
	maxErrorURL  = 120
	maxBreak     = time.Minute
)

var errTooLarge = fmt.Errorf("the answer is larger than %d MiB", maxJSONMiB)

type statusError struct {
	code       int
	url        string
	retryAfter time.Duration
}

func (e *statusError) Error() string {
	text := fmt.Sprintf("cve: GET %s: status %d", shorten(e.url), e.code)
	if e.retryAfter > 0 {
		text += fmt.Sprintf(", retry after %s", e.retryAfter.Round(time.Second))
	}
	return text
}

func TimedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func requestedBreak(err error) time.Duration {
	var se *statusError
	if errors.As(err, &se) {
		return se.retryAfter
	}
	return 0
}

type breakError struct{ error }

func NeedsBreak(err error) bool {
	var be breakError
	return errors.As(err, &be) || requestedBreak(err) > maxBreak
}

func retriable(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.retryAfter > 0 || se.code == http.StatusTooManyRequests || se.code >= http.StatusInternalServerError
	}
	return !TimedOut(err) && !errors.Is(err, context.Canceled) && !errors.Is(err, errTooLarge) && !answeredOtherwise(err)
}

func answeredOtherwise(err error) bool {
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	return errors.As(err, &syntax) || errors.As(err, &mismatch)
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func shorten(endpoint string) string {
	if len(endpoint) <= maxErrorURL {
		return endpoint
	}
	return endpoint[:maxErrorURL] + "..."
}

func waitTurn(ctx context.Context, limiter *rate.Limiter) error {
	if err := limiter.Wait(ctx); err != nil {
		<-ctx.Done()
		return ctx.Err()
	}
	return nil
}

func getJSON(ctx context.Context, client *http.Client, endpoint string, header http.Header, out any) (http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("cve: build request %s: %w", shorten(endpoint), err)
	}
	req.Header.Set(headerAccept, acceptJSON)
	for key, values := range header {
		req.Header[key] = values
	}

	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("cve: GET %s: %w", shorten(endpoint), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, &statusError{code: resp.StatusCode, url: endpoint, retryAfter: fetch.RetryAfter(resp.Header)}
	}
	body := &io.LimitedReader{R: resp.Body, N: maxJSONBytes + 1}
	err = json.NewDecoder(body).Decode(out)
	if body.N == 0 {
		err = errTooLarge
	}
	if err != nil {
		return nil, fmt.Errorf("cve: decode %s: %w", shorten(endpoint), err)
	}
	return resp.Header, nil
}
