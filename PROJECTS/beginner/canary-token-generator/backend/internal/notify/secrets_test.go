/*
©AngelaMos | 2026
secrets_test.go

Tests that no key from a bot token or a webhook URL gets into the log

Each test reads what the service has logged. The real senders talk to servers
that repeat the path in their answers, and sayingSender returns any error that a
test gives it. A key consists of two halves, so that an answer can break off in
the middle of it.

Tests:
  A key in an error page, a redirect, a status line or a trailer is hidden,
    whether it is long or short
  So is half a key at the end of an answer that breaks off
  A long key is hidden also inside a word
  A short key is hidden wherever it is a word, also between escaped characters
  The host name, the names in the query, and words that only begin like a part
    of the path stay
  A receiver that sends the alert back does not get the view ID into the log

Connects to:
  secrets.go, retry.go, service.go - the code under test
  sender.go (telegram), sender.go (webhook) - the two senders
  service_test.go - has sampleInfo() and sampleEvent()
*/

package notify_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify/telegram"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/notify/webhook"
)

const (
	longKeyStart  = "SECRET"
	longKeyEnd    = "KEYSECRETKEY"
	shortKeyStart = "a1b2"
	shortKeyEnd   = "c3d"
)

func toTelegram(server, _ string) (notify.Sender, event.NotifyInfo) {
	info := sampleInfo(telegram.Channel)
	info.TelegramBot = "111222:" + longKeyStart + longKeyEnd
	return telegram.NewSender(telegram.Config{
		APIBase:  server,
		MaxTries: 1,
	}), info
}

func toWebhook(server, path string) (notify.Sender, event.NotifyInfo) {
	info := sampleInfo(webhook.Channel)
	info.WebhookURL = server + path
	return webhook.NewSender(webhook.Config{
		ManageURL:         "https://canary.example.com",
		AllowPrivateHosts: true,
		MaxTries:          1,
	}), info
}

func logOfAnAlert(
	t *testing.T,
	sender notify.Sender,
	info event.NotifyInfo,
) string {
	t.Helper()
	var log bytes.Buffer
	svc := notify.NewService(nil, notify.WithLogger(
		slog.New(slog.NewTextHandler(&log, nil)),
	))
	svc.Register(sender)

	svc.Notify(info, sampleEvent(notStored))
	require.NoError(t, svc.Shutdown(context.Background()))
	return log.String()
}

func answerRaw(t *testing.T, reply string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			t.Errorf("read body: %v", err)
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		if _, err = io.WriteString(conn, reply); err != nil {
			t.Errorf("write: %v", err)
		}
		if err = conn.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}
}

func redirectThenName(t *testing.T, path string) http.HandlerFunc {
	t.Helper()
	const next = "/moved"
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != next {
			http.Redirect(w, r, next, http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		if _, err := io.WriteString(w, "No "+path); err != nil {
			t.Errorf("write: %v", err)
		}
	}
}

func TestService_LogHidesWhatTheReceiverRepeats(t *testing.T) {
	t.Parallel()
	for name, channel := range map[string]struct {
		pathStart, pathEnd, secret string

		aimAt func(server, path string) (notify.Sender, event.NotifyInfo)
	}{
		"telegram": {
			"/bot111222:" + longKeyStart, longKeyEnd + "/sendMessage",
			longKeyStart, toTelegram,
		},
		"webhook": {
			"/services/T0/B0/" + longKeyStart, longKeyEnd,
			longKeyStart, toWebhook,
		},
		"webhook with a short key": {
			"/hook/" + shortKeyStart, shortKeyEnd,
			shortKeyStart, toWebhook,
		},
	} {
		path := channel.pathStart + channel.pathEnd
		for _, receiver := range []struct {
			name, logged string
			answer       http.HandlerFunc
		}{
			{
				"page behind a redirect names the first address",
				"status=404",
				redirectThenName(t, path),
			},
			{
				"redirect to an address that does not parse",
				"invalid URL escape",
				answerRaw(t, "HTTP/1.1 307 Temporary Redirect\r\n"+
					"Location: https://example.com"+path+"%zz\r\n"+
					"Content-Length: 0\r\n\r\n"),
			},
			{
				"request line comes back as the status line",
				"malformed HTTP status code",
				answerRaw(t, "POST "+path+" HTTP/1.1\r\n\r\n"),
			},
			{
				"path in the place of a trailer",
				"malformed MIME header",
				answerRaw(t, "HTTP/1.1 404 Not Found\r\n"+
					"Transfer-Encoding: chunked\r\n\r\n"+
					"0\r\n"+path+"\r\n\r\n"),
			},
			{
				"connection breaks in the middle of the path",
				"unexpected EOF",
				answerRaw(t, "HTTP/1.1 404 Not Found\r\n"+
					"Content-Length: 1000\r\n\r\n"+
					"No "+channel.pathStart),
			},
		} {
			t.Run(name+" "+receiver.name, func(t *testing.T) {
				t.Parallel()
				srv := httptest.NewServer(receiver.answer)
				t.Cleanup(srv.Close)
				sender, info := channel.aimAt(srv.URL, path)

				log := logOfAnAlert(t, sender, info)

				require.Contains(t, log, receiver.logged)
				require.NotContains(t, log, channel.secret)
			})
		}
	}
}

type sayingSender struct{ text string }

func (sayingSender) Channel() string { return webhook.Channel }

func (s sayingSender) Send(
	context.Context, event.NotifyInfo, *event.Event,
) error {
	return errors.New(s.text)
}

func TestService_LogHidesAShortKeyWhereverItIsAWord(t *testing.T) {
	t.Parallel()
	const (
		shortKey = shortKeyStart + shortKeyEnd
		hidden   = "[hidden]"
	)
	info := sampleInfo(webhook.Channel)
	info.WebhookURL = "https://hooks.example.com/hooks/v1/" + shortKey +
		"?token=x%2Fy&z9"
	for said, logged := range map[string]string{
		"no hook " + shortKey + ".":       "no hook " + hidden + ".",
		"no " + shortKey + ".json":        "no " + hidden + ".json",
		"找不到" + shortKey + "。":            "找不到" + hidden + "。",
		"next=%2Fhooks%2F" + shortKey:     "next=%2F" + hidden + "%2F" + hidden,
		"bad token x/y":                   "bad token " + hidden + "/" + hidden,
		"z9 is unknown":                   hidden + " is unknown",
		"lookup hooks.example.com: gone":  "lookup hooks.example.com: gone",
		"v1beta and hooks2 are not ready": "v1beta and hooks2 are not ready",
	} {
		t.Run(said, func(t *testing.T) {
			t.Parallel()

			require.Contains(
				t, logOfAnAlert(t, sayingSender{said}, info), logged,
			)
		})
	}
	for _, escaped := range []string{`\n`, `\/`, `\u002f`, `\u0026`} {
		t.Run("after "+escaped, func(t *testing.T) {
			t.Parallel()

			log := logOfAnAlert(
				t, sayingSender{"no hook:" + escaped + shortKey}, info,
			)

			require.Contains(t, log, "no hook:")
			require.NotContains(t, log, shortKey)
		})
	}
}

func TestService_LogHidesALongKeyAlsoInsideAWord(t *testing.T) {
	t.Parallel()
	const longKey = longKeyStart + longKeyEnd
	info := sampleInfo(webhook.Channel)
	info.WebhookURL = "https://hooks.example.com/" + longKey

	log := logOfAnAlert(t, sayingSender{"no hook" + longKey + "x"}, info)

	require.Contains(t, log, "no hook[hidden]x")
}

func TestService_LogHidesTheViewID(t *testing.T) {
	t.Parallel()
	const viewID = "abcd1111-2222-3333-4444-555555555555"
	echo := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			alert, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("read body: %v", err)
			}
			w.WriteHeader(http.StatusBadRequest)
			if _, err = w.Write(alert); err != nil {
				t.Errorf("write: %v", err)
			}
		},
	))
	t.Cleanup(echo.Close)
	sender, info := toWebhook(echo.URL, "/hook")
	info.ViewID = viewID

	log := logOfAnAlert(t, sender, info)

	require.Contains(t, log, "canary.triggered")
	require.NotContains(t, log, viewID)
}
