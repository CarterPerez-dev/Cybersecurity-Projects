/*
©AngelaMos | 2026
telegram_test.go

Tests for linking a Telegram bot and sending through it

The type bot stands in for the API of Telegram. It remembers the webhook that
the backend registers, and calls it when a chat writes to the bot.

Tests:
  A stranger who writes to a linked bot cannot redirect its alerts
  Only /start with the current code links a chat, also in the form groups use
  A bot that Telegram refuses gets no more alerts until a test message works
  Registering a refused bot again removes its mark

Connects to:
  service.go, handler.go, sender.go, repository.go - the code under test
  bridge.go - LoadChannels() shows whether a bot still gets alerts
  handler_test.go - newAPI() starts the routes and the database
*/

package notifications_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/notifications"
)

const (
	telegramPath = "/notifications/telegram"
	botToken     = "123456789:SECRET"
	owner        = int64(111)
	stranger     = int64(999)
)

type bot struct {
	mu      sync.Mutex
	refusal int
	webhook string
	secret  string
	sentTo  []int64
}

func (b *bot) RoundTrip(r *http.Request) (*http.Response, error) {
	var call struct {
		URL         string `json:"url"`
		SecretToken string `json:"secret_token"`
		ChatID      int64  `json:"chat_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
		return nil, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	status := http.StatusOK
	switch method := path.Base(r.URL.Path); {
	case b.refusal != 0:
		status = b.refusal
	case method == "setWebhook":
		b.webhook, b.secret = call.URL, call.SecretToken
	case method == "sendMessage":
		b.sentTo = append(b.sentTo, call.ChatID)
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("{}")),
		Request:    r,
	}, nil
}

func (b *bot) receive(t *testing.T, a *api, chatID int64, text string) {
	t.Helper()
	update, err := json.Marshal(map[string]any{
		"update_id": 1,
		"message": map[string]any{
			"text": text, "chat": map[string]any{"id": chatID},
		},
	})
	require.NoError(t, err)
	r := httptest.NewRequest(
		http.MethodPost,
		telegramPath+"/webhook/"+path.Base(b.webhook),
		bytes.NewReader(update),
	)
	r.Header.Set("X-Telegram-Bot-Api-Secret-Token", b.secret)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, r)
	require.Equal(t, http.StatusOK, w.Code,
		"Telegram repeats an update that is not answered with 200")
}

type telegramStatus struct {
	Linked      bool   `json:"linked"`
	PendingLink bool   `json:"pending_link"`
	Invalid     bool   `json:"invalid"`
	LinkCode    string `json:"link_code"`
}

func (a *api) request(
	t *testing.T,
	method, target string,
	body, data any,
) int {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, httptest.NewRequest(method, target, bytes.NewReader(raw)))
	if data != nil {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &struct {
			Data any `json:"data"`
		}{Data: data}))
	}
	return w.Code
}

func (a *api) registerBot(t *testing.T) (linkCode string) {
	t.Helper()
	var registered telegramStatus
	require.Equal(t, http.StatusCreated, a.request(t,
		http.MethodPost, telegramPath,
		map[string]string{"bot_token": botToken}, &registered))
	return registered.LinkCode
}

func (a *api) telegram(t *testing.T) telegramStatus {
	t.Helper()
	var status telegramStatus
	require.Equal(t, http.StatusOK, a.request(t,
		http.MethodGet, telegramPath+"/status", nil, &status))
	var listed struct {
		Telegram telegramStatus `json:"telegram"`
	}
	require.Equal(t, http.StatusOK, a.request(t,
		http.MethodGet, channelsPath, nil, &listed))
	require.Equal(t, status, listed.Telegram)
	return status
}

func TestTelegram_AStrangerCannotRedirectTheAlerts(t *testing.T) {
	b := &bot{}
	a := newAPI(t, b)
	code := a.registerBot(t)
	b.receive(t, a, owner, "/start "+code)
	require.True(t, a.telegram(t).Linked)

	b.receive(t, a, stranger, "hi")
	b.receive(t, a, stranger, "/start "+code)

	require.Equal(t, http.StatusNoContent, a.request(t,
		http.MethodPost, telegramPath+"/test", nil, nil))
	require.Equal(t, []int64{owner}, b.sentTo)
}

func TestTelegram_OnlyTheLinkCodeLinksAChat(t *testing.T) {
	b := &bot{}
	a := newAPI(t, b)
	old := a.registerBot(t)
	code := a.registerBot(t)
	require.NotEmpty(t, code)
	require.NotEqual(t, old, code)

	for _, text := range []string{
		"", "hi", "/start", "/start ", "/start 0000", "/start " + old,
		"/stop " + code, code,
	} {
		b.receive(t, a, stranger, text)
		require.Equal(t,
			telegramStatus{PendingLink: true, LinkCode: code},
			a.telegram(t), text)
	}

	b.receive(t, a, owner, "/start@my_bot "+code)
	require.Equal(t, telegramStatus{Linked: true}, a.telegram(t))
}

func TestTelegram_ABotThatIsRefusedGetsNoMoreAlerts(t *testing.T) {
	const revokedToken = http.StatusUnauthorized
	const blockedByOwner = http.StatusForbidden
	b := &bot{}
	a := newAPI(t, b)
	b.receive(t, a, owner, "/start "+a.registerBot(t))
	bridge := notifications.NewBridge(a.service, a.logger)
	test := func() int {
		return a.request(t, http.MethodPost, telegramPath+"/test", nil, nil)
	}
	usable := func() int {
		channels, err := bridge.LoadChannels(t.Context(), a.userID)
		require.NoError(t, err)
		return len(channels)
	}

	for _, b.refusal = range []int{revokedToken, blockedByOwner} {
		require.Equal(t, http.StatusBadGateway, test())
		require.True(t, a.telegram(t).Invalid)
		require.Zero(t, usable())

		b.refusal = 0
		require.Equal(t, http.StatusNoContent, test())
		require.False(t, a.telegram(t).Invalid)
		require.Equal(t, 1, usable())
	}

	b.refusal = http.StatusTooManyRequests
	require.Equal(t, http.StatusBadGateway, test())
	require.False(t, a.telegram(t).Invalid)

	b.refusal = revokedToken
	require.Equal(t, http.StatusBadGateway, test())
	a.registerBot(t)
	require.False(t, a.telegram(t).Invalid)
}
