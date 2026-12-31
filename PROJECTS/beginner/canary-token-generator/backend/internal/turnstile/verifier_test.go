/*
©AngelaMos | 2026
verifier_test.go

Tests for the verifier, with a test server in place of Cloudflare

Tests:
  Without a secret everybody passes, and with one a blank token is refused
  A success counts for the same fingerprint, for five minutes, and only if
    there is a Redis
  A Redis that hangs does not hold up the visitor for long
  Three codes of Cloudflare are mistakes of the visitor, and no others
  A server that cannot be reached is no mistake of the visitor either

Connects to:
  verifier.go - the code under test
  testredis.go - has a Redis that forgets, and that can hang
*/

package turnstile_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testredis"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/turnstile"
)

type fakeRedis struct {
	store map[string]string
}

func (f *fakeRedis) Get(_ context.Context, key string) *redis.StringCmd {
	cmd := redis.NewStringCmd(context.Background())
	if v, ok := f.store[key]; ok {
		cmd.SetVal(v)
	} else {
		cmd.SetErr(redis.Nil)
	}
	return cmd
}

func (f *fakeRedis) SetEx(
	_ context.Context,
	key string,
	value any,
	_ time.Duration,
) *redis.StatusCmd {
	cmd := redis.NewStatusCmd(context.Background())
	if f.store == nil {
		f.store = make(map[string]string)
	}
	if s, ok := value.(string); ok {
		f.store[key] = s
	}
	cmd.SetVal("OK")
	return cmd
}

func startMockSiteverify(
	t *testing.T,
	success bool,
	errorCodes []string,
) (string, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			var body string
			if success {
				body = `{"success":true}`
			} else {
				body = `{"success":false,"error-codes":[`
				for i, c := range errorCodes {
					if i > 0 {
						body += ","
					}
					body += `"` + c + `"`
				}
				body += `]}`
			}
			if _, err := w.Write([]byte(body)); err != nil {
				t.Errorf("write mock: %v", err)
			}
		}),
	)
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

func TestVerifier_EmptySecretBypasses(t *testing.T) {
	v := turnstile.NewVerifier(turnstile.Config{}, &fakeRedis{})
	require.NoError(t, v.Verify(context.Background(), "irrelevant", "fp"))
}

func TestVerifier_EmptyTokenReturnsError(t *testing.T) {
	v := turnstile.NewVerifier(turnstile.Config{SecretKey: "s"}, &fakeRedis{})
	err := v.Verify(context.Background(), "  ", "fp")
	require.ErrorIs(t, err, turnstile.ErrEmptyToken)
}

func TestVerifier_SuccessCachesByFingerprint(t *testing.T) {
	url, hits := startMockSiteverify(t, true, nil)
	r := &fakeRedis{}
	v := turnstile.NewVerifier(turnstile.Config{
		SecretKey: "secret",
		VerifyURL: url,
	}, r)

	require.NoError(t, v.Verify(context.Background(), "tok", "fp1"))
	require.Equal(t, int32(1), hits.Load())

	require.NoError(t, v.Verify(context.Background(), "tok", "fp1"))
	require.Equal(
		t,
		int32(1),
		hits.Load(),
		"cache hit must skip siteverify call",
	)
}

func TestVerifier_ASuccessCountsForFiveMinutes(t *testing.T) {
	t.Parallel()
	url, hits := startMockSiteverify(t, true, nil)
	rdb, server := testredis.Start(t)
	v := turnstile.NewVerifier(turnstile.Config{
		SecretKey: "secret",
		VerifyURL: url,
	}, rdb.Client)
	askedAfter := func(pause time.Duration) int32 {
		server.FastForward(pause)
		require.NoError(t, v.Verify(context.Background(), "tok", "fp"))
		return hits.Load()
	}

	require.Equal(t, int32(1), askedAfter(0))
	require.Equal(t, int32(1), askedAfter(5*time.Minute-time.Second))
	require.Equal(t, int32(2), askedAfter(time.Second))
}

func TestVerifier_DoesNotWaitLongForARedisThatHangs(t *testing.T) {
	t.Parallel()
	const whatGoRedisWaits = 5 * time.Second
	url, _ := startMockSiteverify(t, true, nil)
	rdb, server := testredis.Start(t)
	v := turnstile.NewVerifier(turnstile.Config{
		SecretKey: "secret",
		VerifyURL: url,
	}, rdb.Client)
	server.Freeze()
	start := time.Now()

	require.NoError(t, v.Verify(context.Background(), "tok", "fp"))

	require.Less(t, time.Since(start), whatGoRedisWaits)
}

func TestVerifier_CacheMissForDifferentFingerprint(t *testing.T) {
	url, hits := startMockSiteverify(t, true, nil)
	v := turnstile.NewVerifier(turnstile.Config{
		SecretKey: "secret",
		VerifyURL: url,
	}, &fakeRedis{})

	require.NoError(t, v.Verify(context.Background(), "tok", "fp1"))
	require.NoError(t, v.Verify(context.Background(), "tok", "fp2"))
	require.Equal(t, int32(2), hits.Load())
}

func TestVerifier_FailedSiteverifyReturnsErrVerifyFailed(t *testing.T) {
	url, _ := startMockSiteverify(t, false, []string{"invalid-input-response"})
	v := turnstile.NewVerifier(turnstile.Config{
		SecretKey: "secret",
		VerifyURL: url,
	}, &fakeRedis{})

	err := v.Verify(context.Background(), "tok", "fp")
	require.Error(t, err)
	require.ErrorIs(t, err, turnstile.ErrVerifyFailed)
}

func TestVerifier_BlamesTheVisitorOnlyForTheirOwnMistakes(t *testing.T) {
	for code, visitorsFault := range map[string]bool{
		"missing-input-response": true,
		"invalid-input-response": true,
		"timeout-or-duplicate":   true,
		"missing-input-secret":   false,
		"invalid-input-secret":   false,
		"bad-request":            false,
		"internal-error":         false,
	} {
		t.Run(code, func(t *testing.T) {
			url, _ := startMockSiteverify(t, false, []string{code})
			v := turnstile.NewVerifier(turnstile.Config{
				SecretKey: "secret",
				VerifyURL: url,
			}, &fakeRedis{})

			err := v.Verify(context.Background(), "tok", "fp")

			require.ErrorContains(t, err, code)
			require.Equal(
				t,
				visitorsFault,
				errors.Is(err, turnstile.ErrVerifyFailed),
			)
		})
	}
}

func TestVerifier_NilRedisStillWorks(t *testing.T) {
	url, hits := startMockSiteverify(t, true, nil)
	v := turnstile.NewVerifier(turnstile.Config{
		SecretKey: "secret",
		VerifyURL: url,
	}, nil)

	require.NoError(t, v.Verify(context.Background(), "tok", "fp"))
	require.NoError(t, v.Verify(context.Background(), "tok", "fp"))
	require.Equal(t, int32(2), hits.Load(), "without redis there is no caching")
}

func TestVerifier_NetworkErrorIsWrapped(t *testing.T) {
	v := turnstile.NewVerifier(turnstile.Config{
		SecretKey: "secret",
		VerifyURL: "http://127.0.0.1:1/never",
		Client:    &http.Client{Timeout: 100 * time.Millisecond},
	}, &fakeRedis{})

	err := v.Verify(context.Background(), "tok", "fp")
	require.Error(t, err)
	require.NotErrorIs(t, err, turnstile.ErrVerifyFailed)
}
