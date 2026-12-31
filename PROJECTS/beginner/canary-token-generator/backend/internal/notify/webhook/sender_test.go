/*
©AngelaMos | 2026
sender_test.go

Tests for the webhook sender, with receivers on 127.0.0.1

newSender allows private addresses, or it could not reach these receivers.
newStrictSender has the default, which refuses them.

Tests:
  The JSON has the token and the hit, and the signature fits the secret
  A URL that is unusable or leads to a private address is refused
  Only a 307 or a 308 is followed, five of them at most
  5xx, 408, 425, 429 and failed lookups are tried again, and Retry-After counts
  The error has no secret of the URL if the receiver is down or its page has it
  No redirect passes the URL on

Connects to:
  sender.go - the code under test
*/

package webhook_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify/webhook"
)

const (
	testTokenID = "tokwh01abcde"
	testViewID  = "abcd1111-2222-3333-4444-555555555555"
)

func sampleEvent() *event.Event {
	ua := "TestUA/1.0"
	city := "Toronto"
	country := "CA"
	asnOrg := "Test, Inc."
	asn := 12345
	return &event.Event{
		ID:          7,
		TokenID:     testTokenID,
		TriggeredAt: time.Date(2026, 5, 14, 12, 30, 0, 0, time.UTC),
		SourceIP:    "203.0.113.45",
		UserAgent:   &ua,
		GeoCity:     &city,
		GeoCountry:  &country,
		GeoASN:      &asn,
		GeoASNOrg:   &asnOrg,
		Extra:       json.RawMessage(`{"custom":"value"}`),
	}
}

func sampleInfo(webhookURL string) event.NotifyInfo {
	return event.NotifyInfo{
		TokenID:      testTokenID,
		ViewID:       testViewID,
		Type:         "envfile",
		Memo:         "prod-creds",
		AlertChannel: "webhook",
		WebhookURL:   webhookURL,
	}
}

type capture struct {
	calls    atomic.Int32
	lastBody atomic.Value
	lastSig  atomic.Value
}

func newCaptureServer(
	t *testing.T,
	handler http.HandlerFunc,
) (*httptest.Server, *capture) {
	t.Helper()
	c := &capture{}
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c.calls.Add(1)
			body, err := io.ReadAll(r.Body)
			if err != nil {
				t.Logf("read body: %v", err)
				return
			}
			c.lastBody.Store(body)
			c.lastSig.Store(r.Header.Get("X-Canary-Signature"))
			handler(w, r)
		}),
	)
	t.Cleanup(srv.Close)
	return srv, c
}

func loadBody(t *testing.T, c *capture) []byte {
	t.Helper()
	raw, ok := c.lastBody.Load().([]byte)
	require.True(t, ok, "no body captured")
	return raw
}

func newSender(t *testing.T, opts ...webhook.Option) *webhook.Sender {
	t.Helper()
	return webhook.NewSender(webhook.Config{
		ManageURL:         "https://canary.example.com",
		AllowPrivateHosts: true,
	}, opts...)
}

func newStrictSender(t *testing.T) *webhook.Sender {
	t.Helper()
	return webhook.NewSender(webhook.Config{
		ManageURL: "https://canary.example.com",
	})
}

func TestSender_Channel(t *testing.T) {
	t.Parallel()
	require.Equal(t, "webhook", newSender(t).Channel())
}

func TestSender_Send_PostsToProvidedURL(t *testing.T) {
	t.Parallel()
	srv, cap := newCaptureServer(
		t,
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		},
	)
	s := newSender(t)
	require.NoError(
		t,
		s.Send(context.Background(), sampleInfo(srv.URL), sampleEvent()),
	)
	require.Equal(t, int32(1), cap.calls.Load())
}

func TestSender_Send_BodyEnvelopeShape(t *testing.T) {
	t.Parallel()
	srv, cap := newCaptureServer(
		t,
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		},
	)
	s := newSender(t)
	require.NoError(
		t,
		s.Send(context.Background(), sampleInfo(srv.URL), sampleEvent()),
	)

	var env map[string]any
	require.NoError(t, json.Unmarshal(loadBody(t, cap), &env))

	require.Equal(t, "1", env["version"])
	require.Equal(t, "canary.triggered", env["event"])

	tok, ok := env["token"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, testTokenID, tok["id"])
	require.Equal(t, "envfile", tok["type"])
	require.Equal(t, "prod-creds", tok["memo"])
	require.Equal(
		t,
		"https://canary.example.com/m/"+testViewID,
		tok["manage_url"],
	)

	trig, ok := env["trigger"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "203.0.113.45", trig["source_ip"])
	require.Equal(t, "TestUA/1.0", trig["user_agent"])
	require.NotEmpty(t, trig["triggered_at"])

	geo, ok := trig["geo"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "CA", geo["country"])
	require.Equal(t, "Toronto", geo["city"])
	require.Equal(t, "Test, Inc.", geo["asn_org"])

	extra, ok := trig["extra"].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "value", extra["custom"])
}

func TestSender_Send_NoSignatureWithoutSecret(t *testing.T) {
	t.Parallel()
	srv, cap := newCaptureServer(
		t,
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		},
	)
	s := newSender(t)
	require.NoError(
		t,
		s.Send(context.Background(), sampleInfo(srv.URL), sampleEvent()),
	)
	require.Empty(t, cap.lastSig.Load())
}

func TestSender_Send_HMACSignatureWhenSecretSet(t *testing.T) {
	t.Parallel()
	const secret = "topsecret"
	srv, cap := newCaptureServer(
		t,
		func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		},
	)
	s := webhook.NewSender(webhook.Config{
		ManageURL:         "https://canary.example.com",
		HMACSecret:        secret,
		AllowPrivateHosts: true,
	})
	require.NoError(
		t,
		s.Send(context.Background(), sampleInfo(srv.URL), sampleEvent()),
	)

	body := loadBody(t, cap)
	mac := hmac.New(sha256.New, []byte(secret))
	if _, err := mac.Write(body); err != nil {
		t.Fatal(err)
	}
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	require.Equal(t, want, cap.lastSig.Load())
}

func TestSender_Send_EmptyURLReturnsConfigErr(t *testing.T) {
	t.Parallel()
	s := newSender(t)
	err := s.Send(context.Background(), sampleInfo(""), sampleEvent())
	require.ErrorIs(t, err, webhook.ErrChannelNotConfigured)
}

func TestSender_Send_RejectsNonHTTPScheme(t *testing.T) {
	t.Parallel()
	cases := []string{
		"ftp://example.com/hook",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"not-a-url",
	}
	for _, u := range cases {
		t.Run(u, func(t *testing.T) {
			s := newSender(t)
			err := s.Send(context.Background(), sampleInfo(u), sampleEvent())
			require.ErrorIs(t, err, webhook.ErrInvalidWebhookURL)
		})
	}
}

func TestSender_Send_RejectsURLWithoutHost(t *testing.T) {
	t.Parallel()
	s := newSender(t)
	err := s.Send(
		context.Background(),
		sampleInfo("http:///nohost"),
		sampleEvent(),
	)
	require.ErrorIs(t, err, webhook.ErrInvalidWebhookURL)
}

func TestSender_Send_RejectsURLWithUserInfo(t *testing.T) {
	t.Parallel()
	s := newSender(t)
	err := s.Send(
		context.Background(),
		sampleInfo("https://user:pass@example.com/h"),
		sampleEvent(),
	)
	require.ErrorIs(t, err, webhook.ErrInvalidWebhookURL)
}

func TestSender_Send_RetriesOn5xxThenSucceeds(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n := attempts.Add(1)
			if n == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			w.WriteHeader(http.StatusOK)
		}),
	)
	t.Cleanup(srv.Close)
	s := newSender(t,
		webhook.WithMaxTries(3),
		webhook.WithMaxElapsed(2*time.Second),
		webhook.WithInitialInterval(5*time.Millisecond),
	)
	require.NoError(
		t,
		s.Send(context.Background(), sampleInfo(srv.URL), sampleEvent()),
	)
	require.Equal(t, int32(2), attempts.Load())
}

func TestSender_Send_PermanentOn4xx(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusForbidden)
		}),
	)
	t.Cleanup(srv.Close)
	s := newSender(t,
		webhook.WithMaxTries(5),
		webhook.WithInitialInterval(5*time.Millisecond),
	)
	err := s.Send(context.Background(), sampleInfo(srv.URL), sampleEvent())
	require.Error(t, err)
	require.Equal(t, int32(1), attempts.Load())
}

func TestSender_Send_FollowsOnlyRedirectsThatKeepTheAlert(t *testing.T) {
	t.Parallel()
	cases := []struct {
		status    int
		delivered bool
	}{
		{http.StatusMovedPermanently, false},
		{http.StatusFound, false},
		{http.StatusSeeOther, false},
		{http.StatusTemporaryRedirect, true},
		{http.StatusPermanentRedirect, true},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			t.Parallel()
			receiver, received := newCaptureServer(
				t,
				func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusOK)
				},
			)
			front, asked := newCaptureServer(
				t,
				func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, receiver.URL+"/hook", tc.status)
				},
			)
			s := webhook.NewSender(webhook.Config{
				HMACSecret:        "topsecret",
				AllowPrivateHosts: true,
				InitialInterval:   5 * time.Millisecond,
			})

			err := s.Send(
				context.Background(), sampleInfo(front.URL), sampleEvent(),
			)

			require.Equal(t, int32(1), asked.calls.Load(),
				"asking again would get the same redirect")
			if tc.delivered {
				require.NoError(t, err)
				require.Equal(t, loadBody(t, asked), loadBody(t, received))
				require.Equal(t, asked.lastSig.Load(), received.lastSig.Load())
				return
			}
			require.ErrorIs(t, err, webhook.ErrWebhookAPI)
			require.Zero(t, received.calls.Load(),
				"the redirect turns the alert into an empty GET")
		})
	}
}

func TestSender_Send_GivesUpOnARedirectLoop(t *testing.T) {
	t.Parallel()
	const maxHops = 5
	srv, asked := newCaptureServer(
		t,
		func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/again", http.StatusTemporaryRedirect)
		},
	)
	s := newSender(t, webhook.WithInitialInterval(5*time.Millisecond))

	err := s.Send(context.Background(), sampleInfo(srv.URL), sampleEvent())

	require.ErrorIs(t, err, webhook.ErrWebhookAPI)
	require.Equal(t, int32(1+maxHops), asked.calls.Load())
}

func TestSender_Send_ErrorsHideTheSecretInTheURL(t *testing.T) {
	t.Parallel()
	const (
		firstHalf    = "SECRET"
		secret       = firstHalf + "KEY"
		hookPath     = "/services/T0/B0/" + secret
		escapedPath  = "/hooks/" + secret + "%20a"
		decodedPath  = "/hooks/" + secret + " a"
		hookQuery    = "/v1/messages?key=1&token=" + secret + "%3D"
		longestReply = 4096
	)
	unreachable := httptest.NewServer(http.NotFoundHandler())
	unreachable.Close()
	answering := func(status int, requestURI, page string) string {
		srv, _ := newCaptureServer(
			t,
			func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
				if _, err := io.WriteString(w, page); err != nil {
					t.Logf("write: %v", err)
				}
			},
		)
		return srv.URL + requestURI
	}
	redirectingTo := func(target string) string {
		srv := httptest.NewServer(
			http.RedirectHandler(target, http.StatusTemporaryRedirect),
		)
		t.Cleanup(srv.Close)
		return srv.URL
	}
	cases := []struct{ name, url, stillSays string }{
		{
			"receiver is down",
			unreachable.URL + hookPath,
			"connection refused",
		},
		{
			"URL that does not parse",
			"https://hooks.example.com" + hookPath + "\n",
			"invalid control character",
		},
		{
			"error page names the path",
			answering(http.StatusNotFound, hookPath, "Cannot POST "+hookPath),
			"Cannot POST",
		},
		{
			"error page escapes the slashes",
			answering(
				http.StatusNotFound,
				hookPath,
				`{"message":"No route services\/T0\/B0\/`+secret+`"}`,
			),
			"No route",
		},
		{
			"error page names the last part of the path",
			answering(
				http.StatusNotFound,
				hookPath,
				`"POST `+secret+`" is not registered`,
			),
			"is not registered",
		},
		{
			"error page names the path as it was sent",
			answering(http.StatusNotFound, escapedPath, "No "+escapedPath),
			"status=404",
		},
		{
			"error page names the path decoded",
			answering(http.StatusNotFound, escapedPath, "No "+decodedPath),
			"status=404",
		},
		{
			"error page names the query",
			answering(http.StatusNotFound, hookQuery, "No "+hookQuery),
			"status=404",
		},
		{
			"error page names the query decoded",
			answering(http.StatusForbidden, hookQuery, "Bad token "+secret+"="),
			"Bad token",
		},
		{
			"one part of the path is the start of another",
			answering(
				http.StatusNotFound,
				"/incoming/incoming-"+secret,
				"No incoming-"+secret,
			),
			"status=404",
		},
		{
			"error page is cut off in the middle of the secret",
			answering(
				http.StatusNotFound,
				hookPath,
				strings.Repeat(".", longestReply-len("/"+firstHalf))+
					"/"+secret,
			),
			"status=404",
		},
		{
			"page behind a redirect names its own path",
			redirectingTo(
				answering(http.StatusNotFound, hookPath, "No "+hookPath),
			),
			"status=404",
		},
		{
			"error page shares a letter with the path",
			answering(http.StatusGone, "/x/"+secret, "next time, ask first"),
			"next time, ask first",
		},
		{
			"redirect page names the path",
			answering(http.StatusMovedPermanently, hookPath, hookPath),
			"status=301",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSender(t, webhook.WithMaxTries(1))
			err := s.Send(
				context.Background(), sampleInfo(tc.url), sampleEvent(),
			)
			require.ErrorContains(t, err, tc.stillSays)
			require.NotContains(t, err.Error(), firstHalf,
				"the service logs this text")
		})
	}
}

func TestSender_Send_KeepsTheAddressFromWhereARedirectLeads(t *testing.T) {
	t.Parallel()
	referers := make(chan string, 1)
	next := httptest.NewServer(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			referers <- r.Referer()
		}),
	)
	t.Cleanup(next.Close)
	first := httptest.NewServer(
		http.RedirectHandler(next.URL, http.StatusTemporaryRedirect),
	)
	t.Cleanup(first.Close)

	require.NoError(t, newSender(t).Send(
		context.Background(),
		sampleInfo(first.URL+"/services/T0/B0/SECRETKEY"),
		sampleEvent(),
	))

	require.Empty(t, <-referers, "the next server would log it")
}

func TestSender_Send_RetriesTransientClientErrors(t *testing.T) {
	t.Parallel()
	for _, status := range []int{
		http.StatusRequestTimeout,
		http.StatusTooEarly,
		http.StatusTooManyRequests,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			t.Parallel()
			var attempts atomic.Int32
			srv := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if attempts.Add(1) == 1 {
						w.WriteHeader(status)
						return
					}
					w.WriteHeader(http.StatusOK)
				}),
			)
			t.Cleanup(srv.Close)
			s := newSender(t, webhook.WithInitialInterval(5*time.Millisecond))
			require.NoError(t, s.Send(
				context.Background(), sampleInfo(srv.URL), sampleEvent(),
			))
			require.Equal(t, int32(2), attempts.Load())
		})
	}
}

func TestSender_Send_HonorsRetryAfter(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		retryAfter func() string
	}{
		{"seconds", func() string { return "1" }},
		{"date", func() string {
			return time.Now().Add(2 * time.Second).UTC().
				Format(http.TimeFormat)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var attempts atomic.Int32
			srv := httptest.NewServer(
				http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					if attempts.Add(1) == 1 {
						w.Header().Set("Retry-After", tc.retryAfter())
						w.WriteHeader(http.StatusTooManyRequests)
						return
					}
					w.WriteHeader(http.StatusOK)
				}),
			)
			t.Cleanup(srv.Close)
			s := newSender(t, webhook.WithInitialInterval(5*time.Millisecond))

			start := time.Now()
			require.NoError(t, s.Send(
				context.Background(), sampleInfo(srv.URL), sampleEvent(),
			))

			require.Equal(t, int32(2), attempts.Load())
			require.Greater(t, time.Since(start), 900*time.Millisecond)
		})
	}
}

func TestSender_Send_RetriesFailedLookups(t *testing.T) {
	var lookups atomic.Int32
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			lookups.Add(1)
			return nil, errors.New("resolver unreachable")
		},
	}
	t.Cleanup(func() { net.DefaultResolver = original })

	lookupsFor := func(tries uint) int32 {
		s := webhook.NewSender(webhook.Config{
			MaxTries:        tries,
			InitialInterval: time.Millisecond,
		})
		require.Error(t, s.Send(
			context.Background(),
			sampleInfo("https://receiver.example/x"),
			sampleEvent(),
		))
		return lookups.Swap(0)
	}

	once := lookupsFor(1)
	require.Positive(t, once)
	require.Equal(t, 3*once, lookupsFor(3))
}

func TestSender_Send_AbortsAfterMaxTries(t *testing.T) {
	t.Parallel()
	var attempts atomic.Int32
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		}),
	)
	t.Cleanup(srv.Close)
	s := newSender(t,
		webhook.WithMaxTries(3),
		webhook.WithMaxElapsed(5*time.Second),
		webhook.WithInitialInterval(2*time.Millisecond),
	)
	err := s.Send(context.Background(), sampleInfo(srv.URL), sampleEvent())
	require.Error(t, err)
	require.Equal(t, int32(3), attempts.Load())
}

func TestSender_Validate_BlocksPrivateHosts(t *testing.T) {
	t.Parallel()
	s := newStrictSender(t)
	cases := []string{
		"http://127.0.0.1/",
		"http://127.0.0.1:6379/",
		"http://10.0.0.1/",
		"http://10.255.255.255/",
		"http://172.16.0.1/",
		"http://172.31.255.255/",
		"http://192.168.1.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://100.64.0.1/",
		"http://0.0.0.0/",
		"http://[::1]/",
		"http://[fd00::1]/",
		"http://[fe80::1]/",
	}
	for _, raw := range cases {
		raw := raw
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			err := s.Validate(context.Background(), raw)
			require.ErrorIsf(
				t,
				err,
				webhook.ErrBlockedHost,
				"expected ErrBlockedHost for %q",
				raw,
			)
		})
	}
}

func TestSender_Validate_AllowsPublicLiteralIPs(t *testing.T) {
	t.Parallel()
	s := newStrictSender(t)
	cases := []string{
		"https://8.8.8.8/",
		"https://1.1.1.1/",
		"http://203.0.113.45:8080/hook",
		"https://[2001:db8::1]/",
	}
	for _, raw := range cases {
		raw := raw
		t.Run(raw, func(t *testing.T) {
			t.Parallel()
			require.NoError(t, s.Validate(context.Background(), raw))
		})
	}
}

func TestSender_Send_BlocksPrivateHostByDefault(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	)
	t.Cleanup(srv.Close)

	s := newStrictSender(t)
	err := s.Send(context.Background(), sampleInfo(srv.URL), sampleEvent())
	require.ErrorIs(
		t,
		err,
		webhook.ErrBlockedHost,
		"strict sender must refuse to send to loopback URL",
	)
}

func TestSender_Send_DoesNotRetryABlockedHost(t *testing.T) {
	t.Parallel()
	s := webhook.NewSender(webhook.Config{InitialInterval: 5 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	err := s.Send(ctx, sampleInfo("http://127.0.0.1:9/x"), sampleEvent())
	require.ErrorIs(t, err, webhook.ErrBlockedHost)
}

func TestSender_Send_RespectsContextCancel(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(
		http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
			time.Sleep(2 * time.Second)
		}),
	)
	t.Cleanup(srv.Close)
	s := newSender(t,
		webhook.WithMaxTries(3),
		webhook.WithInitialInterval(5*time.Millisecond),
	)
	ctx, cancel := context.WithTimeout(
		context.Background(),
		100*time.Millisecond,
	)
	defer cancel()
	err := s.Send(ctx, sampleInfo(srv.URL), sampleEvent())
	require.Error(t, err)
	require.True(
		t,
		errors.Is(err, context.DeadlineExceeded) ||
			errors.Is(err, context.Canceled),
		"expected context error, got %v",
		err,
	)
}
