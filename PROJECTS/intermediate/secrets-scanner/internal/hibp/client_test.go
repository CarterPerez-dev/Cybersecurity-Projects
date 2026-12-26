/*
©AngelaMos | 2026
client_test.go

Tests for hibp/client.go

Tests:
  sha1Hash produces correct uppercase hex SHA-1 for known input
  Check() identifies breached secrets and returns the correct count
  Check() correctly marks clean secrets as not breached
  LRU cache prevents duplicate HTTP calls for the same secret
  A response cut short is an error, is not cached, and never yields a count
  Non-200 server responses propagate as errors
  429 responses trigger retries and succeed once the server recovers
  All 3 retries exhausted returns a "retries exhausted" error
  Five failed checks in a row open the circuit breaker, also when each one
    takes seconds of retries, and one successful request a minute later closes
    it again
  Cancelled context fails Check() before the HTTP call reaches the server

The test of the breaker runs in a synctest bubble, where the seconds between
retries pass as soon as nothing else is left to do.
*/

package hibp

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sony/gobreaker/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSha1Hash(t *testing.T) {
	t.Parallel()
	got := sha1Hash("password")
	assert.Equal(t,
		"5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8",
		got,
	)
}

func TestClientCheckBreached(t *testing.T) {
	t.Parallel()

	hash := sha1Hash("password")
	prefix := hash[:5]
	suffix := hash[5:]

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/range/"+prefix, r.URL.Path)
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf( //nolint:errcheck
				w,
				"%s:3861493\n",
				suffix,
			)
			fmt.Fprintf( //nolint:errcheck
				w,
				"0000000000000000000000000000DEAD0:0\n",
			)
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	result, err := client.Check(context.Background(), "password")
	require.NoError(t, err)
	assert.True(t, result.Breached)
	assert.Equal(t, 3861493, result.Count)
}

func TestClientCheckClean(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, //nolint:errcheck
				"0000000000000000000000000000AAAA0:5\n")
			fmt.Fprintf( //nolint:errcheck
				w,
				"0000000000000000000000000000BBBB0:2\n",
			)
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	result, err := client.Check(
		context.Background(), "unique_password_not_in_breach",
	)
	require.NoError(t, err)
	assert.False(t, result.Breached)
	assert.Equal(t, 0, result.Count)
}

func TestClientCachesResults(t *testing.T) {
	t.Parallel()

	callCount := 0
	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			callCount++
			hash := sha1Hash("cached_secret")
			suffix := hash[5:]
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "%s:42\n", suffix) //nolint:errcheck
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	result1, err := client.Check(
		context.Background(), "cached_secret",
	)
	require.NoError(t, err)
	assert.True(t, result1.Breached)

	result2, err := client.Check(
		context.Background(), "cached_secret",
	)
	require.NoError(t, err)
	assert.True(t, result2.Breached)
	assert.Equal(t, 42, result2.Count)
	assert.Equal(t, 1, callCount)
}

func TestClientRejectsTruncatedResponse(t *testing.T) {
	t.Parallel()

	matching := sha1Hash("password")[5:] + ":3861493\r\n"
	body := "0000000000000000000000000000AAAA0:5\r\n" + matching

	tests := map[string]string{
		"before the matching line": body[:20],
		"inside the breach count":  strings.TrimSuffix(body, "1493\r\n"),
	}

	for name, truncated := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32
			server := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
					if calls.Add(1) == 1 {
						fmt.Fprint(w, truncated) //nolint:errcheck
						return
					}
					fmt.Fprint(w, body) //nolint:errcheck
				}),
			)
			defer server.Close()

			client := NewClient()
			client.baseURL = server.URL + "/range/"

			_, err := client.Check(context.Background(), "password")
			require.Error(t, err)

			result, err := client.Check(context.Background(), "password")
			require.NoError(t, err)
			assert.Equal(t, Result{Breached: true, Count: 3861493}, result)
			assert.EqualValues(t, 2, calls.Load())
		})
	}
}

func TestClientHandlesServerError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	_, err := client.Check(context.Background(), "test")
	assert.Error(t, err)
}

func TestClientRetries429(t *testing.T) {
	t.Parallel()

	hash := sha1Hash("retryable")
	suffix := hash[5:]

	attempts := 0
	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts++
			if attempts < 3 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "%s:10\n", suffix) //nolint:errcheck
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	result, err := client.Check(context.Background(), "retryable")
	require.NoError(t, err)
	assert.True(t, result.Breached)
	assert.Equal(t, 10, result.Count)
	assert.Equal(t, 3, attempts)
}

func TestClientRetries429Exhausted(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusTooManyRequests)
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	_, err := client.Check(context.Background(), "always429")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "retries exhausted")
}

type stubTransport func() int

func (s stubTransport) RoundTrip(*http.Request) (*http.Response, error) {
	time.Sleep(100 * time.Millisecond)
	return &http.Response{StatusCode: s(), Body: http.NoBody}, nil
}

func TestClientStopsAskingAfterFiveFailedChecks(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		status           int
		requestsPerCheck int
	}{
		"server error": {http.StatusInternalServerError, 1},
		"rate limited": {http.StatusTooManyRequests, maxRetries},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				status, requests := tc.status, 0
				client := NewClient()
				client.httpClient.Transport = stubTransport(func() int {
					requests++
					return status
				})
				checks := 0
				check := func() error {
					checks++
					_, err := client.Check(t.Context(), strconv.Itoa(checks))
					return err
				}

				for range 5 {
					require.Error(t, check())
				}
				require.Equal(t, 5*tc.requestsPerCheck, requests)
				for range 20 {
					require.ErrorIs(t, check(), gobreaker.ErrOpenState)
				}
				require.Equal(t, 5*tc.requestsPerCheck, requests)

				time.Sleep(openFor + time.Second)
				require.NotErrorIs(t, check(), gobreaker.ErrOpenState)
				require.ErrorIs(t, check(), gobreaker.ErrOpenState)
				require.Equal(t, 6*tc.requestsPerCheck, requests)

				time.Sleep(openFor + time.Second)
				status = http.StatusOK
				require.NoError(t, check())
				status = tc.status
				for range 5 {
					require.NotErrorIs(t, check(), gobreaker.ErrOpenState)
				}
				require.ErrorIs(t, check(), gobreaker.ErrOpenState)
			})
		})
	}
}

func TestClientContextCancellation(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "AAAA0:1\n") //nolint:errcheck
		}),
	)
	defer server.Close()

	client := NewClient()
	client.baseURL = server.URL + "/range/"

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := client.Check(ctx, "test")
	assert.Error(t, err)
}
