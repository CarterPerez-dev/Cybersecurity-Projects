/*
©AngelaMos | 2026
client.go

Have I Been Pwned API client with caching, circuit breaker, and rate limiting

Checks whether a secret appears in known data breaches using the HIBP
k-anonymity range API. Only the SHA-1 hash prefix is sent; the suffix is
compared locally. Results are cached in a 10k-entry LRU. A token-bucket rate
limiter enforces one request per 200ms with burst 5. After a 429 response the
client asks again, up to 3 times in all, 2 and 4 seconds apart.

A circuit breaker opens after 5 failed checks in a row and lets one request
through a minute later. It has no Interval, which would clear the count of
failures on a schedule: checks that run into the rate limit take 6 seconds
each, so a count that is cleared twice a minute never gets to 5.

A match only counts once the response was read to its end. The scanner hands
out the last line of a response that was cut short like any other, so its
breach count can be missing digits.

Callers print the errors, and a url.Error quotes the request URL, which ends in
the hash prefix. Only the cause inside it is returned.

Key exports:
  Client - HTTP client wiring together cache, circuit breaker, and rate limiter
  NewClient - creates a Client with all defaults configured
  Result - breach outcome (Breached bool, Count int)

Connects to:
  cli/scan.go - creates a Client and calls Check() on generic password/secret findings
*/

package hibp

import (
	"bufio"
	"context"
	"crypto/sha1"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/sony/gobreaker/v2"
	"golang.org/x/time/rate"
)

type Result struct {
	Breached bool
	Count    int
}

type Client struct {
	httpClient *http.Client
	baseURL    string
	cache      *lru.Cache[string, Result]
	breaker    *gobreaker.CircuitBreaker[Result]
	limiter    *rate.Limiter
}

func NewClient() *Client {
	cache, err := lru.New[string, Result](10000)
	if err != nil {
		panic(fmt.Errorf("create HIBP cache: %w", err))
	}

	breaker := gobreaker.NewCircuitBreaker[Result](
		gobreaker.Settings{
			Name:        "hibp",
			MaxRequests: 1,
			Timeout:     openFor,
			ReadyToTrip: func(
				counts gobreaker.Counts,
			) bool {
				return counts.ConsecutiveFailures >= maxFailures
			},
		},
	)

	return &Client{
		httpClient: &http.Client{
			Timeout: 10 * time.Second,
		},
		baseURL: "https://api.pwnedpasswords.com/range/",
		cache:   cache,
		breaker: breaker,
		limiter: rate.NewLimiter(rate.Every(200*time.Millisecond), 5),
	}
}

func (c *Client) Check(
	ctx context.Context, secret string,
) (Result, error) {
	hash := sha1Hash(secret)
	prefix := hash[:5]
	suffix := hash[5:]

	if cached, ok := c.cache.Get(hash); ok {
		return cached, nil
	}

	if err := c.limiter.Wait(ctx); err != nil {
		return Result{}, fmt.Errorf("rate limit: %w", err)
	}

	result, err := c.breaker.Execute(func() (Result, error) {
		return c.queryAPI(ctx, prefix, suffix)
	})
	if err != nil {
		return Result{}, err
	}

	c.cache.Add(hash, result)
	return result, nil
}

const (
	maxRetries  = 3
	maxFailures = 5
	openFor     = 60 * time.Second
)

func (c *Client) queryAPI(
	ctx context.Context, prefix, suffix string,
) (Result, error) {
	endpoint := c.baseURL + prefix

	for attempt := range maxRetries {
		if attempt > 0 {
			backoff := time.Duration(attempt) * 2 * time.Second
			select {
			case <-ctx.Done():
				return Result{}, ctx.Err()
			case <-time.After(backoff):
			}
		}

		result, retry, err := c.doQuery(ctx, endpoint, suffix)
		if !retry {
			return result, err
		}
	}

	return Result{}, fmt.Errorf("HIBP API: retries exhausted (429)")
}

func (c *Client) doQuery(
	ctx context.Context, endpoint, suffix string,
) (Result, bool, error) {
	req, err := http.NewRequestWithContext(
		ctx, http.MethodGet, endpoint, nil,
	)
	if err != nil {
		return Result{}, false,
			fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", "portia-secrets-scanner/1.0")
	req.Header.Set("Add-Padding", "true")

	resp, err := c.httpClient.Do(req) //nolint:gosec
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return Result{}, false,
			fmt.Errorf("HIBP request: %w", err)
	}
	defer resp.Body.Close() //nolint:errcheck

	if resp.StatusCode == http.StatusTooManyRequests {
		return Result{}, true, nil
	}

	if resp.StatusCode != http.StatusOK {
		return Result{}, false, fmt.Errorf(
			"HIBP API status: %d", resp.StatusCode,
		)
	}

	var result Result
	scanner := bufio.NewScanner(resp.Body)
	upperSuffix := strings.ToUpper(suffix)
	for scanner.Scan() {
		line := scanner.Text()
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 || parts[0] != upperSuffix {
			continue
		}
		trimmed := strings.TrimSpace(parts[1])
		count, err := strconv.Atoi(trimmed)
		if err != nil {
			return Result{}, false, fmt.Errorf(
				"parse breach count %q: %w",
				trimmed,
				err,
			)
		}
		result = Result{Breached: true, Count: count}
	}
	if err := scanner.Err(); err != nil {
		return Result{}, false,
			fmt.Errorf("read HIBP response: %w", err)
	}

	return result, false, nil
}

func sha1Hash(s string) string {
	h := sha1.New()
	h.Write([]byte(s))
	return fmt.Sprintf("%X", h.Sum(nil))
}
