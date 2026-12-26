// ©AngelaMos | 2026
// http.go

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

	"golang.org/x/time/rate"
)

const (
	headerAccept = "Accept"
	acceptJSON   = "application/json"
	maxJSONBytes = 32 << 20
	maxErrorURL  = 120
)

type statusError struct {
	code int
	url  string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("cve: GET %s: status %d", shorten(e.url), e.code)
}

func TimedOut(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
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
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxJSONBytes))
		return nil, &statusError{code: resp.StatusCode, url: endpoint}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBytes)).Decode(out); err != nil {
		return nil, fmt.Errorf("cve: decode %s: %w", shorten(endpoint), err)
	}
	return resp.Header, nil
}
