/*
©AngelaMos | 2026
secrets_test.go

Tests that the key in a bot token or a webhook path does not get into the log

The real senders talk to servers that repeat the path in their answers, and each
test reads what the service has logged. The key consists of two halves, so that
an answer can break off in the middle of it. A part of the path that is shorter
than eight characters stays in the log on purpose (secrets.go).

Tests:
  A key in an error page, a redirect, a status line or a trailer is hidden
  So is half a key at the end of an answer that breaks off

Connects to:
  secrets.go, retry.go, service.go - the code under test
  sender.go (telegram), sender.go (webhook) - the two senders
  service_test.go - has sampleInfo() and sampleEvent()
*/

package notify_test

import (
	"bytes"
	"context"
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
	keyStart = "SECRET"
	keyEnd   = "KEYSECRETKEY"

	botPathStart  = "/bot111222:" + keyStart
	botPathEnd    = keyEnd + "/sendMessage"
	hookPathStart = "/services/T0/B0/" + keyStart
	hookPathEnd   = keyEnd
)

func toTelegram(server string) (notify.Sender, event.NotifyInfo) {
	info := sampleInfo(telegram.Channel)
	info.TelegramBot = "111222:" + keyStart + keyEnd
	return telegram.NewSender(telegram.Config{
		APIBase:  server,
		MaxTries: 1,
	}), info
}

func toWebhook(server string) (notify.Sender, event.NotifyInfo) {
	info := sampleInfo(webhook.Channel)
	info.WebhookURL = server + hookPathStart + hookPathEnd
	return webhook.NewSender(webhook.Config{
		AllowPrivateHosts: true,
		MaxTries:          1,
	}), info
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
		pathStart, pathEnd string
		aimAt              func(server string) (notify.Sender, event.NotifyInfo)
	}{
		telegram.Channel: {botPathStart, botPathEnd, toTelegram},
		webhook.Channel:  {hookPathStart, hookPathEnd, toWebhook},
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
				sender, info := channel.aimAt(srv.URL)
				var log bytes.Buffer
				svc := notify.NewService(nil, notify.WithLogger(
					slog.New(slog.NewTextHandler(&log, nil)),
				))
				svc.Register(sender)

				svc.Notify(info, sampleEvent(0))
				require.NoError(t, svc.Shutdown(context.Background()))

				require.Contains(t, log.String(), receiver.logged)
				require.NotContains(t, log.String(), keyStart)
			})
		}
	}
}
