/*
©AngelaMos | 2026
handler_test.go

Tests for the API of the Slack and Discord channels

The requests go through the real routes to a Postgres in a container. The type
outside takes the place of the network: it answers every request of the sender
and remembers what was sent where.

Tests:
  Without a key the routes say that notifications are disabled
  A successful test makes an invalid channel usable again, a 503 does not
  Only webhooks on the hosts of the chosen service are accepted
  A stored URL on another host is never called, and no redirect is followed
  A failed test names the reason and not the URL

Connects to:
  handler.go, service.go, sender.go, webhook.go - the code under test
  bridge_test.go, telegram_test.go - use the helpers of this file as well
  testdb.go - starts Postgres
*/

package notifications_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/notifications"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const (
	channelsPath = "/notifications/channels"
	slackURL     = "https://hooks.slack.com/services/T000/B000/SECRET"
	discordURL   = "https://discord.com/api/webhooks/42/SECRET"
)

type outside struct {
	status   int
	location string
	err      error

	mu       sync.Mutex
	requests []string
	bodies   []string
}

func (o *outside) RoundTrip(r *http.Request) (*http.Response, error) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.requests = append(o.requests, r.URL.String())
	o.bodies = append(o.bodies, string(body))
	if o.err != nil {
		return nil, o.err
	}
	resp := &http.Response{
		StatusCode: o.status,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("")),
		Request:    r,
	}
	if o.location != "" {
		resp.Header.Set("Location", o.location)
	}
	return resp, nil
}

func (o *outside) answer(status int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.status = status
}

func (o *outside) Requests() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.requests...)
}

type logBuffer struct {
	mu   sync.Mutex
	text strings.Builder
}

func (l *logBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *logBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

type api struct {
	http.Handler
	db      *sqlx.DB
	enc     *notifications.Encryptor
	service *notifications.Service
	logger  *slog.Logger
	logs    *logBuffer
	userID  string
}

func encryptor(t *testing.T, key byte) *notifications.Encryptor {
	t.Helper()
	enc, err := notifications.NewEncryptor(
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{key}, 32)))
	require.NoError(t, err)
	return enc
}

func newAPI(t *testing.T, transport http.RoundTripper) *api {
	t.Helper()
	logs := &logBuffer{}
	a := &api{
		db:     testdb.New(t),
		enc:    encryptor(t, 7),
		logger: slog.New(slog.NewTextHandler(logs, nil)),
		logs:   logs,
	}
	require.NoError(t, a.db.Get(&a.userID, `
		INSERT INTO users (email, password_hash)
		VALUES ('user@example.com', 'x') RETURNING id`))
	a.service = notifications.NewService(
		notifications.NewRepository(a.db),
		a.enc,
		notifications.NewSender(
			notifications.SenderConfig{Transport: transport}),
		"https://dashboard.example.com",
		a.logger,
	)

	r := chi.NewRouter()
	notifications.NewHandler(a.service).RegisterRoutes(r, signedIn(a.userID))
	a.Handler = r
	return a
}

func signedIn(userID string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(w, r.WithContext(context.WithValue(
					r.Context(), middleware.UserIDKey, userID)))
			},
		)
	}
}

func (a *api) create(
	t *testing.T,
	channelType, webhookURL string,
) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"type": channelType, "label": "mine", "webhook_url": webhookURL,
	})
	require.NoError(t, err)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(
		http.MethodPost, channelsPath, bytes.NewReader(body)))
	return w
}

func (a *api) store(t *testing.T, channelType, webhookURL string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]string{"webhook_url": webhookURL})
	require.NoError(t, err)
	config, nonce, err := a.enc.Encrypt(raw)
	require.NoError(t, err)
	ch := &notifications.Channel{
		ID: uuid.NewString(), UserID: a.userID, Type: channelType,
		Label: "stored", ConfigEnc: config, Nonce: nonce,
	}
	require.NoError(t,
		notifications.NewRepository(a.db).CreateChannel(t.Context(), ch))
	return ch.ID
}

func (a *api) test(id string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(
		http.MethodPost, channelsPath+"/"+id+"/test", nil))
	return w
}

func (a *api) isInvalid(t *testing.T, id string) bool {
	t.Helper()
	var listed notifications.ChannelListResponse
	require.Equal(t, http.StatusOK,
		a.request(t, http.MethodGet, channelsPath, nil, &listed))
	for _, ch := range listed.Channels {
		if ch.ID == id {
			return ch.Invalid
		}
	}
	require.Fail(t, "channel is not listed")
	return false
}

func TestHandler_WithoutAKeyEveryRouteSaysThatAlertsAreOff(t *testing.T) {
	r := chi.NewRouter()
	notifications.NewHandler(nil).RegisterRoutes(r, signedIn("someone"))

	for _, route := range [][2]string{
		{http.MethodGet, channelsPath},
		{http.MethodPost, channelsPath},
		{http.MethodPost, channelsPath + "/1/test"},
		{http.MethodPost, telegramPath},
		{http.MethodGet, telegramPath + "/status"},
	} {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(route[0], route[1], nil))
		require.Equal(t, http.StatusServiceUnavailable, w.Code, route)
		require.Contains(t, w.Body.String(), "NOTIFICATIONS_DISABLED")
	}
}

func TestHandler_ASuccessfulTestMakesAChannelUsableAgain(t *testing.T) {
	network := &outside{status: http.StatusNotFound}
	a := newAPI(t, network)
	id := a.store(t, notifications.ChannelTypeDiscord, discordURL)

	require.Equal(t, http.StatusBadGateway, a.test(id).Code)
	require.True(t, a.isInvalid(t, id))
	network.answer(http.StatusServiceUnavailable)
	require.Equal(t, http.StatusBadGateway, a.test(id).Code)
	require.True(t, a.isInvalid(t, id))

	network.answer(http.StatusNoContent)
	require.Equal(t, http.StatusNoContent, a.test(id).Code)
	require.False(t, a.isInvalid(t, id))
}

func TestHandler_AcceptsOnlyWebhooksOfTheSelectedService(t *testing.T) {
	a := newAPI(t, &outside{status: http.StatusNoContent})

	for _, accepted := range [][2]string{
		{notifications.ChannelTypeSlack, slackURL},
		{
			notifications.ChannelTypeSlack,
			"https://hooks.slack-gov.com/services/T0/B0/x",
		},
		{notifications.ChannelTypeDiscord, discordURL},
		{
			notifications.ChannelTypeDiscord,
			"https://discordapp.com/api/webhooks/1/x",
		},
		{
			notifications.ChannelTypeDiscord,
			"https://ptb.discord.com/api/webhooks/1/x",
		},
		{
			notifications.ChannelTypeDiscord,
			"https://CANARY.discord.com/api/webhooks/1/x",
		},
	} {
		w := a.create(t, accepted[0], accepted[1])
		require.Equal(t, http.StatusCreated, w.Code, accepted[1])
	}

	for _, refused := range []string{
		"http://127.0.0.1:5432/",
		"http://169.254.169.254/latest/meta-data",
		"http://redis:6379/",
		"https://postgres/",
		"http://hooks.slack.com/services/T0/B0/x",
		"https://hooks.slack.com:8443/services/T0/B0/x",
		"https://user:pass@hooks.slack.com/services/T0/B0/x",
		"https://hooks.slack.com.example.com/services/T0/B0/x",
		"https://hooks.slack.com@127.0.0.1/",
		discordURL,
	} {
		w := a.create(t, notifications.ChannelTypeSlack, refused)
		require.Equal(t, http.StatusBadRequest, w.Code, refused)
		require.Contains(t, w.Body.String(), "hooks.slack.com")
	}
}

func TestHandler_NeverCallsAStoredURLOutsideTheService(t *testing.T) {
	network := &outside{status: http.StatusOK}
	a := newAPI(t, network)

	w := a.test(a.store(
		t, notifications.ChannelTypeSlack, "http://127.0.0.1:6379/"))

	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Empty(t, network.Requests())
}

func TestHandler_DoesNotFollowRedirects(t *testing.T) {
	network := &outside{
		status:   http.StatusTemporaryRedirect,
		location: "http://127.0.0.1:6379/",
	}
	a := newAPI(t, network)

	w := a.test(a.store(t, notifications.ChannelTypeSlack, slackURL))

	require.Equal(t, http.StatusBadGateway, w.Code)
	require.Equal(t, []string{slackURL}, network.Requests())
}

func TestHandler_TestFailureSaysWhyWithoutTheURL(t *testing.T) {
	for reason, network := range map[string]*outside{
		"slack answered with status 404": {
			status: http.StatusNotFound,
		},
		"the service could not be reached": {
			err: errors.New("dial tcp 10.0.0.1:443: i/o timeout"),
		},
	} {
		t.Run(reason, func(t *testing.T) {
			a := newAPI(t, network)
			w := a.test(a.store(t, notifications.ChannelTypeSlack, slackURL))
			require.Equal(t, http.StatusBadGateway, w.Code)

			var body struct {
				Error struct {
					Message string `json:"message"`
				} `json:"error"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
			require.Equal(t, reason, body.Error.Message)
		})
	}
}
