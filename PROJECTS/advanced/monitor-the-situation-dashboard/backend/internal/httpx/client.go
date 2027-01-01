/*
©AngelaMos | 2026
client.go

HTTP client for the APIs, feeds and files of the providers

It limits how often it asks. A request that gets a 5xx or no answer is repeated,
by default for up to a minute. After a 429 the client waits as long as the
provider says. If that takes too long, requests fail at once until then, but for
an hour at most. They also fail at once for a while after several requests in a
row got no answer. Whoever asks says how large the answer may be, so a broken
provider cannot fill the memory.

Key exports:
  Client, New, Config - Sends GET requests to one provider
  OneAttempt - Value of MaxRetryElapsed with which no request is repeated
  StatusError - Error for a 4xx other than 429, which is not repeated
  RateLimitError - Error after a 429, with the time of the next attempt
  ErrTooLarge - Error for an answer above the limit

Connects to:
  limiter.go - has the rate limit and the circuit breaker
  collectors - all that poll a provider use this client
  abuseipdb, greynoise, isc - look up addresses with it
*/

package httpx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/sony/gobreaker/v2"
	"golang.org/x/time/rate"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/ratelimit"
)

const (
	defaultRequestTimeout      = 30 * time.Second
	defaultMaxRetryElapsed     = 60 * time.Second
	defaultInitialRetryBackoff = 500 * time.Millisecond
	defaultMaxRetryBackoff     = 10 * time.Second
	defaultAPIKeyHeader        = "X-API-Key"
	clientErrorBodyLimit       = 4096
	maxDrainedBytes            = 64 << 10

	defaultUserAgent = "monitor-the-situation/1.0 " +
		"(+https://github.com/CarterPerez-dev/Cybersecurity-Projects)"

	maxPause     = time.Hour
	defaultPause = 5 * time.Minute
)

const OneAttempt = time.Nanosecond

var ErrTooLarge = errors.New("answer is too large")

type Config struct {
	Name                     string
	BaseURL                  string
	Headers                  http.Header
	BearerToken              string
	APIKey                   string
	APIKeyHeader             string
	Rate                     rate.Limit
	Burst                    int
	ConsecutiveFailureBudget uint32
	BreakerTimeout           time.Duration
	RequestTimeout           time.Duration
	MaxRetryElapsed          time.Duration
	UserAgent                string
}

type Client struct {
	cfg     Config
	limiter *ratelimit.Limiter[*http.Response]
	hc      *http.Client
	refusal atomic.Pointer[RateLimitError]
}

type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("client error %d: %s", e.Code, e.Body)
}

type RateLimitError struct {
	Until time.Time
}

func (e *RateLimitError) Error() string {
	return "rate limited until " + e.Until.UTC().Format(time.RFC3339)
}

func New(cfg Config) *Client {
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = defaultRequestTimeout
	}
	if cfg.MaxRetryElapsed <= 0 {
		cfg.MaxRetryElapsed = defaultMaxRetryElapsed
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = defaultUserAgent
	}
	limiter := ratelimit.New[*http.Response](ratelimit.Config{
		Name:                     cfg.Name,
		Rate:                     cfg.Rate,
		Burst:                    cfg.Burst,
		ConsecutiveFailureBudget: cfg.ConsecutiveFailureBudget,
		BreakerTimeout:           cfg.BreakerTimeout,
	})
	return &Client{
		cfg:     cfg,
		limiter: limiter,
		hc:      &http.Client{Timeout: cfg.RequestTimeout},
	}
}

func (c *Client) GetJSON(
	ctx context.Context,
	path string,
	query url.Values,
	limit int64,
	out any,
) error {
	body, err := c.GetBytes(ctx, path, query, limit)
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

func (c *Client) GetBytes(
	ctx context.Context,
	path string,
	query url.Values,
	limit int64,
) ([]byte, error) {
	resp, err := c.get(ctx, path, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s%s: %w", c.cfg.Name, path, err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: %s%s has more than %d bytes",
			ErrTooLarge, c.cfg.Name, path, limit)
	}
	return body, nil
}

func (c *Client) get(
	ctx context.Context,
	path string,
	query url.Values,
) (*http.Response, error) {
	target, err := c.resolveURL(path, query)
	if err != nil {
		return nil, err
	}
	if refusal := c.refusal.Load(); refusal != nil &&
		time.Now().Before(refusal.Until) {
		return nil, refusal
	}

	bo := backoff.NewExponentialBackOff()
	bo.MaxElapsedTime = c.cfg.MaxRetryElapsed
	bo.InitialInterval = defaultInitialRetryBackoff
	bo.MaxInterval = defaultMaxRetryBackoff

	var resp *http.Response
	op := func() error {
		r, opErr := c.limiter.Do(
			ctx,
			func(rctx context.Context) (*http.Response, error) {
				return c.do(rctx, target)
			},
		)
		switch {
		case errors.Is(opErr, gobreaker.ErrOpenState):
			return backoff.Permanent(opErr)
		case opErr != nil:
			return opErr
		case r.StatusCode == http.StatusTooManyRequests:
			retryAfter := parseRetryAfter(r.Header.Get("Retry-After"))
			drainAndClose(r)
			if bo.GetElapsedTime()+retryAfter > bo.MaxElapsedTime {
				return backoff.Permanent(c.pause(retryAfter))
			}
			select {
			case <-ctx.Done():
				return backoff.Permanent(ctx.Err())
			case <-time.After(retryAfter):
			}
			return fmt.Errorf("upstream %d", r.StatusCode)
		case r.StatusCode >= 500 && r.StatusCode <= 599:
			drainAndClose(r)
			return fmt.Errorf("upstream %d", r.StatusCode)
		case r.StatusCode >= 400:
			body, _ := io.ReadAll(io.LimitReader(r.Body, clientErrorBodyLimit))
			drainAndClose(r)
			return backoff.Permanent(
				&StatusError{Code: r.StatusCode, Body: string(body)},
			)
		}
		resp = r
		return nil
	}
	if err := backoff.Retry(op, backoff.WithContext(bo, ctx)); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *Client) pause(wait time.Duration) *RateLimitError {
	refusal := &RateLimitError{Until: time.Now().Add(wait)}
	c.refusal.Store(refusal)
	slog.Warn("upstream refuses requests",
		"name", c.cfg.Name, "until", refusal.Until)
	return refusal
}

func (c *Client) do(
	ctx context.Context,
	target string,
) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.cfg.UserAgent)
	for k, vs := range c.cfg.Headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if c.cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.BearerToken)
	}
	if c.cfg.APIKey != "" {
		header := c.cfg.APIKeyHeader
		if header == "" {
			header = defaultAPIKeyHeader
		}
		req.Header.Set(header, c.cfg.APIKey)
	}
	return c.hc.Do(req)
}

func (c *Client) resolveURL(path string, query url.Values) (string, error) {
	base, err := url.Parse(c.cfg.BaseURL)
	if err != nil {
		return "", err
	}
	rel, err := url.Parse(path)
	if err != nil {
		return "", err
	}
	resolved := base.ResolveReference(rel)
	if query != nil {
		resolved.RawQuery = query.Encode()
	}
	return resolved.String(), nil
}

func parseRetryAfter(v string) time.Duration {
	if secs, err := strconv.Atoi(v); err == nil && secs > 0 {
		return time.Duration(min(secs, int(maxPause.Seconds()))) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(time.Now()) {
		return min(time.Until(t), maxPause)
	}
	return defaultPause
}

func drainAndClose(r *http.Response) {
	if r == nil || r.Body == nil {
		return
	}
	_, _ = io.CopyN(io.Discard, r.Body, maxDrainedBytes)
	_ = r.Body.Close()
}
