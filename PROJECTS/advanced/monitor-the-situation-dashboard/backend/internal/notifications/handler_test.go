/*
©AngelaMos | 2026
handler_test.go

Tests for the API of the Slack and Discord channels

The requests go through the real routes to a Postgres in a container. The type
outside takes the place of the network: it answers every request of the sender
and remembers what was sent where. The type memory takes the place of Postgres
for tests that do not need its SQL.

Tests:
  Without a key the routes say that notifications are disabled
  An ID that is no UUID is not found, and Telegram hears that the bot is gone
  A field that breaks a rule is refused by its name, and so is a broken body
  A database that fails is a 500 on every route, without the reason. A bot that
    cannot be loaded is not taken for one that nobody has registered
  The status of a bot does not claim what the backend does not know
  A bot can be removed or replaced within the time of a request while Telegram
    hangs
  Nobody sees, tests or removes a channel or a bot of somebody else, and those
    that are refused are only marked as invalid for their owner
  Every channel is listed as it was sent, the newest first, and its messages go
    to its URL
  A successful test makes an invalid channel usable again, a 503 does not
  Only webhooks on the hosts of the chosen service are accepted
  A stored URL on another host is never called, and no redirect is followed
  A failed test names the reason and not the URL, with a status that Cloudflare
    does not replace

Connects to:
  handler.go, service.go, sender.go, webhook.go - the code under test
  deadline.go (middleware), config.yaml - limit the time of a request
  telegram_test.go - has request(), telegram() and linkBot()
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
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/config"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/notifications"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const (
	channelsPath = "/notifications/channels"
	slackURL     = "https://hooks.slack.com/services/T000/B000/SECRET"
	discordURL   = "https://discord.com/api/webhooks/42/SECRET"
	someone      = "someone"
	requestTime  = 12 * time.Second
)

type outside struct {
	status   int
	location string
	err      error

	mu       sync.Mutex
	requests []string
	bodies   []string
}

var errNoJSON = errors.New("the services only read JSON")

func (o *outside) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("Content-Type") != "application/json" {
		return nil, errNoJSON
	}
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
	db := testdb.New(t)
	a := apiWith(t, notifications.NewRepository(db), transport)
	a.db = db
	return a.asNewUser(t)
}

func apiWith(
	t *testing.T,
	repo notifications.Repository,
	transport http.RoundTripper,
) *api {
	t.Helper()
	logs := &logBuffer{}
	a := &api{
		enc:    encryptor(t, 7),
		logger: slog.New(slog.NewTextHandler(logs, nil)),
		logs:   logs,
	}
	a.service = notifications.NewService(
		repo,
		a.enc,
		notifications.NewSender(
			notifications.SenderConfig{Transport: transport}),
		"https://dashboard.example.com",
		a.logger,
	)
	return a.as(someone)
}

func (a *api) asNewUser(t *testing.T) *api {
	t.Helper()
	var userID string
	require.NoError(t, a.db.Get(&userID, `
		INSERT INTO users (email, password_hash)
		VALUES (gen_random_uuid() || '@example.com', 'x') RETURNING id`))
	theirs := a.as(userID)
	theirs.Handler = middleware.Deadline(requestTime)(theirs.Handler)
	return theirs
}

func (a *api) as(userID string) *api {
	theirs := *a
	theirs.userID = userID
	r := chi.NewRouter()
	notifications.NewHandler(a.service).RegisterRoutes(r, signedIn(userID))
	theirs.Handler = r
	return &theirs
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

func (a *api) list(t *testing.T) notifications.ChannelListResponse {
	t.Helper()
	var listed notifications.ChannelListResponse
	require.Equal(t, http.StatusOK,
		a.request(t, http.MethodGet, channelsPath, nil, &listed))
	return listed
}

func (a *api) isInvalid(t *testing.T, id string) bool {
	t.Helper()
	for _, ch := range a.list(t).Channels {
		if ch.ID == id {
			return ch.Invalid
		}
	}
	require.Fail(t, "channel is not listed")
	return false
}

func TestHandler_WithoutAKeyEveryRouteSaysThatAlertsAreOff(t *testing.T) {
	r := chi.NewRouter()
	notifications.NewHandler(nil).RegisterRoutes(r, signedIn(someone))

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

type memory struct {
	notifications.Repository
	channels []notifications.Channel

	mu      sync.Mutex
	bots    map[string]*notifications.TelegramWebhook
	failure error
}

func remember(bots ...*notifications.TelegramWebhook) *memory {
	m := &memory{bots: map[string]*notifications.TelegramWebhook{}}
	for _, bot := range bots {
		m.bots[bot.UserID] = bot
	}
	return m
}

func (m *memory) ListChannels(
	context.Context,
	string,
) ([]notifications.Channel, error) {
	return m.channels, nil
}

func (m *memory) GetTelegramWebhook(
	ctx context.Context,
	userID string,
) (*notifications.TelegramWebhook, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failure != nil {
		return nil, m.failure
	}
	if m.bots[userID] == nil {
		return nil, core.ErrNotFound
	}
	return m.bots[userID], ctx.Err()
}

func (m *memory) UpsertTelegramWebhook(
	ctx context.Context,
	bot *notifications.TelegramWebhook,
) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ctx.Err() == nil {
		m.bots[bot.UserID] = bot
	}
	return ctx.Err()
}

func (m *memory) DeleteTelegramWebhook(
	ctx context.Context,
	userID string,
) (*notifications.TelegramWebhook, error) {
	bot, err := m.GetTelegramWebhook(ctx, userID)
	if err == nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.bots, userID)
	}
	return bot, err
}

func askWithoutDatabase(
	repo notifications.Repository,
	method, path string,
) *httptest.ResponseRecorder {
	return sendWithoutDatabase(repo, method, path, "{}")
}

func sendWithoutDatabase(
	repo notifications.Repository,
	method, path, body string,
) *httptest.ResponseRecorder {
	r := chi.NewRouter()
	notifications.NewHandler(notifications.NewService(
		repo, nil, nil, "https://dashboard.example.com", nil,
	)).RegisterRoutes(r, signedIn(someone))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	return w
}

func TestHandler_AnIDThatIsNoUUIDBelongsToNobody(t *testing.T) {
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodDelete, channelsPath + "/1", http.StatusNotFound},
		{http.MethodPost, channelsPath + "/1/test", http.StatusNotFound},
		{http.MethodPost, telegramPath + "/webhook/1", http.StatusGone},
	} {
		w := askWithoutDatabase(nil, tc.method, tc.path)
		require.Equal(t, tc.status, w.Code, tc.path)
	}
}

func TestHandler_SaysWhichFieldBreaksTheRules(t *testing.T) {
	long := strings.Repeat("x", 2048)
	for _, tc := range []struct{ path, field, value, problem string }{
		{channelsPath, "type", "", "is required"},
		{channelsPath, "type", "telegram", "must be one of: slack discord"},
		{channelsPath, "label", "", "is required"},
		{channelsPath, "label", long, "must be at most 100"},
		{channelsPath, "webhook_url", "", "is required"},
		{channelsPath, "webhook_url", "slack.com", "must be a valid URL"},
		{channelsPath, "webhook_url", slackURL + long, "must be at most 2048"},
		{telegramPath, "bot_token", "", "is required"},
		{telegramPath, "bot_token", "123456789", "must be at least 10"},
		{telegramPath, "bot_token", long, "must be at most 200"},
	} {
		fields := map[string]string{
			"type": notifications.ChannelTypeSlack, "label": "mine",
			"webhook_url": slackURL, "bot_token": botToken,
		}
		fields[tc.field] = tc.value
		body, err := json.Marshal(fields)
		require.NoError(t, err)
		w := sendWithoutDatabase(nil, http.MethodPost, tc.path, string(body))
		require.Equal(t, http.StatusBadRequest, w.Code, tc)
		require.Contains(t, w.Body.String(),
			`"message":"`+tc.field+" "+tc.problem)

		w = sendWithoutDatabase(nil, http.MethodPost, tc.path, "{")
		require.Equal(t, http.StatusBadRequest, w.Code, tc.path)
		require.Contains(t, w.Body.String(), "invalid request body")
	}
	w := sendWithoutDatabase(nil, http.MethodPost,
		telegramPath+"/webhook/"+uuid.NewString(), "{")
	require.Equal(t, http.StatusBadRequest, w.Code)
}

func TestHandler_ADatabaseThatFailsIsNotTheFaultOfTheClient(t *testing.T) {
	a := newAPI(t, newBots())
	require.NoError(t, a.db.Close())
	const fields = `{"type":"slack","label":"mine","webhook_url":"` +
		slackURL + `","bot_token":"` + botToken + `"}`
	id := "/" + uuid.NewString()
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, channelsPath},
		{http.MethodPost, channelsPath},
		{http.MethodDelete, channelsPath + id},
		{http.MethodPost, channelsPath + id + "/test"},
		{http.MethodGet, telegramPath + "/status"},
		{http.MethodPost, telegramPath},
		{http.MethodDelete, telegramPath},
		{http.MethodPost, telegramPath + "/test"},
		{http.MethodPost, telegramPath + "/webhook" + id},
	} {
		w := httptest.NewRecorder()
		a.ServeHTTP(w, httptest.NewRequest(
			route.method, route.path, strings.NewReader(fields)))
		require.Equal(t, http.StatusInternalServerError, w.Code, route)
		require.Contains(t, w.Body.String(), `"INTERNAL_ERROR"`, route)
		require.NotContains(t, w.Body.String(), "closed", route)
	}
}

func TestHandler_ABotThatCannotBeLoadedIsNotMissing(t *testing.T) {
	stored := remember()
	stored.failure = errors.New("connection refused")
	a := apiWith(t, stored, newBots())
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, channelsPath},
		{http.MethodGet, telegramPath + "/status"},
		{http.MethodPost, telegramPath},
		{http.MethodPost, telegramPath + "/test"},
	} {
		require.Equal(t, http.StatusInternalServerError, a.request(t,
			route.method, route.path,
			map[string]string{"bot_token": botToken}, nil), route)
	}
	require.Empty(t, stored.bots)
}

func TestHandler_TheStatusOfABotHasOnlyWhatIsKnown(t *testing.T) {
	const status = `{
		"configured": true, "linked": false, "pending_link": true,
		"invalid": false, "link_code": "code",
		"webhook_url": "https://dashboard.example.com` +
		`/api/v1/notifications/telegram/webhook/7",
		"created_at": "2026-03-04T05:06:07Z"
	}`
	code := "code"
	repo := remember(&notifications.TelegramWebhook{
		UserID: someone, WebhookUUID: "7", PendingLink: true, LinkCode: &code,
		CreatedAt: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC),
	})
	for path, want := range map[string]string{
		telegramPath + "/status": status,
		channelsPath:             `{"channels":[],"telegram":` + status + `}`,
	} {
		w := askWithoutDatabase(repo, http.MethodGet, path)
		require.JSONEq(t,
			`{"success":true,"data":`+want+`}`, w.Body.String(), path)
	}

	const without = `{"configured":false,"linked":false,"pending_link":false,
		"invalid":false}`
	for path, want := range map[string]string{
		telegramPath + "/status": without,
		channelsPath:             `{"channels":[],"telegram":` + without + `}`,
	} {
		w := askWithoutDatabase(remember(), http.MethodGet, path)
		require.JSONEq(t,
			`{"success":true,"data":`+want+`}`, w.Body.String(), path)
	}
}

type noAnswer struct{}

func (noAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestHandler_ABotCanBeChangedWhileTelegramHangs(t *testing.T) {
	server, err := config.LoadServer("../../config.yaml")
	require.NoError(t, err)

	for name, token := range map[string]string{
		"removed": noBot, "replaced": anotherToken,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a := apiWith(t, remember(), noAnswer{})
				a.Handler = middleware.Deadline(
					server.RequestTimeout)(a.Handler)
				a.registerBot(t)

				started := time.Now()
				registered := a.change(t, token)
				require.LessOrEqual(t,
					time.Since(started), server.RequestTimeout)
				require.False(t, registered.WebhookRegistered)
				require.Equal(t,
					registered.LinkCode, a.telegram(t).LinkCode)
			})
		})
	}
}

func TestHandler_NobodyReachesTheChannelsOfSomebodyElse(t *testing.T) {
	const discord = notifications.ChannelTypeDiscord
	nothing := notifications.ChannelListResponse{
		Channels: []notifications.ChannelResponse{},
	}
	network := &outside{status: http.StatusOK}
	neighbor := newAPI(t, network)
	theirs := neighbor.store(t, discord, discordURL)
	neighbor.linkBot(t)
	before := neighbor.list(t)

	a := neighbor.asNewUser(t)
	require.Equal(t, nothing, a.list(t))
	mine := a.store(t, discord, discordURL)
	a.linkBot(t)
	remove := func(path string) int {
		return a.request(t, http.MethodDelete, path, nil, nil)
	}
	require.Equal(t, http.StatusNotFound, a.test(theirs).Code)
	require.Equal(t, http.StatusNotFound, remove(channelsPath+"/"+theirs))

	network.answer(http.StatusUnauthorized)
	require.Equal(t, http.StatusFailedDependency, a.test(mine).Code)
	require.Equal(t, http.StatusFailedDependency, a.request(t,
		http.MethodPost, telegramPath+"/test", nil, nil))
	require.True(t, a.isInvalid(t, mine))
	require.True(t, a.telegram(t).Invalid)

	require.Equal(t, http.StatusNoContent, remove(channelsPath+"/"+mine))
	require.Equal(t, http.StatusNoContent, remove(telegramPath))
	require.Equal(t, nothing, a.list(t))
	require.Equal(t, before, neighbor.list(t))
}

func TestHandler_AChannelIsListedAndUsedAsItWasSent(t *testing.T) {
	network := &outside{status: http.StatusOK}
	a := newAPI(t, network)
	listed := []notifications.ChannelResponse{}
	for channelType, url := range map[string]string{
		notifications.ChannelTypeSlack:   slackURL,
		notifications.ChannelTypeDiscord: discordURL,
	} {
		w := a.create(t, channelType, url)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		var created struct {
			Data notifications.ChannelResponse `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
		require.WithinDuration(t,
			time.Now(), created.Data.CreatedAt, time.Hour)
		require.Equal(t, notifications.ChannelResponse{
			ID: created.Data.ID, Type: channelType, Label: "mine",
			CreatedAt: created.Data.CreatedAt,
		}, created.Data)
		listed = slices.Insert(listed, 0, created.Data)
		require.Equal(t, listed, a.list(t).Channels)

		require.Equal(t, http.StatusNoContent, a.test(created.Data.ID).Code)
		requests := network.Requests()
		require.Equal(t, url, requests[len(requests)-1])
	}
}

func TestHandler_ASuccessfulTestMakesAChannelUsableAgain(t *testing.T) {
	network := &outside{status: http.StatusNotFound}
	a := newAPI(t, network)
	id := a.store(t, notifications.ChannelTypeDiscord, discordURL)

	require.Equal(t, http.StatusFailedDependency, a.test(id).Code)
	require.True(t, a.isInvalid(t, id))
	network.answer(http.StatusServiceUnavailable)
	require.Equal(t, http.StatusFailedDependency, a.test(id).Code)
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

	require.Equal(t, http.StatusFailedDependency, w.Code)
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
			require.Equal(t, http.StatusFailedDependency, w.Code)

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
