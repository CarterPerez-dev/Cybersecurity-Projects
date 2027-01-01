/*
©AngelaMos | 2026
telegram_test.go

Tests for linking a Telegram bot, sending through it, replacing and removing it

The type bots stands in for the API of Telegram. It remembers the webhook of
each bot, and calls that of the latest one when a chat writes to it. With a
pause it accepts one webhook per bot in that time, as the real API does. Where
time matters, the clock is that of synctest, and the bots are stored in memory.

Tests:
  A stranger who writes to a linked bot cannot redirect its alerts
  Only the current code links a chat, and only if Telegram knows the secret
  The answer to a registration says whether Telegram has accepted the webhook
  Another bot replaces the first one, and gets alerts once it is linked
  A bot that is removed is gone at Telegram too, unless somebody else uses it
  A token that cannot be decrypted keeps no bot, and the log says so
  Of changes that overlap, the last one counts, and they are made in their order
  A change goes on after its page is closed, and waits for others, but not forever
  A bot gets no alerts while Telegram refuses it, until a test message works

Connects to:
  service.go, turns.go, handler.go, sender.go - the code under test
  repository.go - stores the bots, and is under test as well
  bridge.go - LoadChannels() shows whether a bot gets alerts
  deadline.go (middleware) - limits the time of a request
  handler_test.go - newAPI() starts the routes and the database, and memory
    takes the place of the database
*/

package notifications_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/notifications"
)

const (
	telegramPath = "/notifications/telegram"
	botToken     = "123456789:SECRET"
	anotherToken = "987654321:SECRET"
	noBot        = ""
	owner        = int64(111)
	stranger     = int64(999)
)

type webhook struct {
	url, secret  string
	updates      []string
	forgetsOlder bool
}

type call struct {
	Method             string   `json:"method"`
	URL                string   `json:"url"`
	SecretToken        string   `json:"secret_token"`
	AllowedUpdates     []string `json:"allowed_updates"`
	DropPendingUpdates bool     `json:"drop_pending_updates"`
	ChatID             int64    `json:"chat_id"`
	Text               string   `json:"text"`
}

type delay struct{ request, answer time.Duration }

type bots struct {
	mu       sync.Mutex
	refusal  int
	next     delay
	pause    time.Duration
	accepted map[string]time.Time
	webhooks map[string]webhook
	history  []string
	latest   string
	sentTo   []int64
	sentBy   string
	lastText string
}

func newBots() *bots {
	return &bots{
		accepted: map[string]time.Time{},
		webhooks: map[string]webhook{},
	}
}

func (b *bots) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("Content-Type") != "application/json" {
		return nil, errNoJSON
	}
	var c call
	if err := json.NewDecoder(r.Body).Decode(&c); err != nil {
		return nil, err
	}
	token, method := path.Split(strings.TrimPrefix(r.URL.Path, "/bot"))
	c.Method = method
	takes := b.takeDelay()
	if err := onItsWay(r.Context(), takes.request); err != nil {
		return nil, err
	}
	token = strings.TrimSuffix(token, "/")
	status, answer := b.carryOut(token, c), `{"ok":true,"result":true}`
	if method == "getWebhookInfo" {
		answer = fmt.Sprintf(
			`{"ok":true,"result":{"url":%q}}`, b.webhookOf(token).url)
	}
	if err := onItsWay(r.Context(), takes.answer); err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader(answer)),
		Request:    r,
	}, nil
}

func (b *bots) webhookOf(token string) webhook {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.webhooks[token]
}

func (b *bots) takeDelay() delay {
	b.mu.Lock()
	defer b.mu.Unlock()
	next := b.next
	b.next = delay{}
	return next
}

func onItsWay(ctx context.Context, takes time.Duration) error {
	if takes == 0 {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(takes):
		return nil
	}
}

func (b *bots) carryOut(token string, c call) (status int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	last, known := b.accepted[token]
	switch {
	case b.refusal != 0:
		return b.refusal
	case c.Method == "setWebhook":
		if known && time.Since(last) < b.pause {
			return http.StatusTooManyRequests
		}
		b.accepted[token] = time.Now()
		b.webhooks[token] = webhook{
			c.URL, c.SecretToken, c.AllowedUpdates, c.DropPendingUpdates,
		}
		b.history = append(b.history, "set "+token)
		b.latest = token
	case !known:
		return http.StatusNotFound
	case c.Method == "deleteWebhook":
		delete(b.webhooks, token)
		b.history = append(b.history, "delete "+token)
	case c.Method == "sendMessage":
		b.sentTo = append(b.sentTo, c.ChatID)
		b.sentBy, b.lastText = token, c.Text
	}
	return http.StatusOK
}

func (w webhook) call(
	t *testing.T,
	a *api,
	chatID int64,
	text string,
) *httptest.ResponseRecorder {
	t.Helper()
	update, err := json.Marshal(map[string]any{
		"update_id": 1,
		"message": map[string]any{
			"text": text, "chat": map[string]any{"id": chatID},
		},
	})
	require.NoError(t, err)
	return w.deliver(a, string(update))
}

func (w webhook) deliver(a *api, update string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(
		http.MethodPost,
		telegramPath+"/webhook/"+path.Base(w.url),
		strings.NewReader(update),
	)
	r.Header.Set("X-Telegram-Bot-Api-Secret-Token", w.secret)
	answer := httptest.NewRecorder()
	a.ServeHTTP(answer, r)
	return answer
}

func (b *bots) receive(t *testing.T, a *api, chatID int64, text string) {
	t.Helper()
	w := b.webhooks[b.latest].call(t, a, chatID, text)
	require.Equal(t, http.StatusOK, w.Code,
		"Telegram repeats an update that is not answered with 200")
	if w.Body.Len() == 0 {
		return
	}
	require.Equal(t, "application/json", w.Header().Get("Content-Type"))
	var c call
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &c))
	require.Equal(t, http.StatusOK, b.carryOut(b.latest, c))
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

func (a *api) change(
	t *testing.T,
	token string,
) (registered notifications.RegisterTelegramResponse) {
	t.Helper()
	if token == noBot {
		require.Contains(t,
			[]int{http.StatusNoContent, http.StatusNotFound},
			a.request(t, http.MethodDelete, telegramPath, nil, nil))
		return registered
	}
	require.Equal(t, http.StatusCreated, a.request(t,
		http.MethodPost, telegramPath,
		map[string]string{"bot_token": token}, &registered))
	return registered
}

func (a *api) registerBot(t *testing.T) (linkCode string) {
	t.Helper()
	return a.change(t, botToken).LinkCode
}

func (a *api) linkBot(t *testing.T) {
	t.Helper()
	_, err := a.db.Exec(`
		UPDATE telegram_webhooks
		   SET chat_id = $1, pending_link = false, link_code = NULL
		 WHERE link_code = $2`, owner, a.registerBot(t))
	require.NoError(t, err)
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
	b := newBots()
	a := newAPI(t, b)
	code := a.registerBot(t)
	b.receive(t, a, owner, "/start "+code)
	require.True(t, a.telegram(t).Linked)
	b.sentTo = nil

	b.receive(t, a, stranger, "hi")
	b.receive(t, a, stranger, "/start "+code)

	require.Equal(t, http.StatusNoContent, a.request(t,
		http.MethodPost, telegramPath+"/test", nil, nil))
	require.Equal(t, []int64{owner}, b.sentTo)
}

func TestTelegram_OnlyTheLinkCodeLinksAChatAndGetsAnAnswer(t *testing.T) {
	b := newBots()
	a := newAPI(t, b)
	neighbor := a.asNewUser(t)
	theirs := neighbor.registerBot(t)
	old := a.registerBot(t)
	code := a.registerBot(t)
	require.Len(t, code, hex.EncodedLen(16))
	require.NotEqual(t, old, code)

	for _, text := range []string{
		"", "hi", "/start", "/start ", "/start 0000", "/start " + old,
		"/stop " + code, code, "/start " + theirs,
	} {
		b.receive(t, a, stranger, text)
		require.Equal(t,
			telegramStatus{PendingLink: true, LinkCode: code},
			a.telegram(t), text)
	}
	require.Empty(t, b.sentTo)

	b.receive(t, a, owner, "/start@my_bot "+code)
	require.Equal(t, telegramStatus{Linked: true}, a.telegram(t))
	require.Equal(t, []int64{owner}, b.sentTo)
	require.Contains(t, b.lastText, "this chat is linked")
	require.Equal(t,
		telegramStatus{PendingLink: true, LinkCode: theirs},
		neighbor.telegram(t))
}

func TestTelegram_OnlyTelegramCanLinkAChat(t *testing.T) {
	b := newBots()
	a := newAPI(t, b)
	code := a.registerBot(t)
	itsWebhook := b.webhooks[botToken]
	require.Len(t, itsWebhook.secret, hex.EncodedLen(32))
	for _, secret := range []string{"", "a guess"} {
		w := webhook{url: itsWebhook.url, secret: secret}.
			call(t, a, stranger, "/start "+code)
		require.Equal(t, http.StatusUnauthorized, w.Code)
		require.Equal(t,
			telegramStatus{PendingLink: true, LinkCode: code},
			a.telegram(t))
	}
	require.Equal(t, http.StatusOK,
		itsWebhook.deliver(a, `{"update_id":1}`).Code)
}

func TestTelegram_ARegistrationSaysWhetherTheWebhookWasAccepted(
	t *testing.T,
) {
	synctest.Test(t, func(t *testing.T) {
		b := newBots()
		a := apiWith(t, remember(), b)
		for _, tc := range []struct {
			refusal int
			takes   time.Duration
		}{
			{0, 0},
			{http.StatusUnauthorized, 0},
			{http.StatusTooManyRequests, time.Second},
		} {
			b.refusal = tc.refusal
			started := time.Now()
			registered := a.change(t, botToken)
			require.Equal(t, tc.refusal == 0, registered.WebhookRegistered)
			require.Equal(t, tc.takes, time.Since(started))
		}
	})
}

func TestTelegram_AnotherBotReplacesTheFirst(t *testing.T) {
	b := newBots()
	a := newAPI(t, b)
	a.linkBot(t)
	_, err := a.db.Exec(`
		UPDATE telegram_webhooks SET created_at = now() - interval '1 year'`)
	require.NoError(t, err)

	code := a.change(t, anotherToken).LinkCode
	require.Equal(t,
		telegramStatus{PendingLink: true, LinkCode: code}, a.telegram(t))
	require.NotContains(t, b.webhooks, botToken)
	var registered time.Time
	require.NoError(t, a.db.Get(
		&registered, `SELECT created_at FROM telegram_webhooks`))
	require.WithinDuration(t, time.Now(), registered, time.Hour)

	b.receive(t, a, owner, "/start "+code)
	require.Equal(t, telegramStatus{Linked: true}, a.telegram(t))
	b.sentTo, b.sentBy = nil, noBot
	require.Equal(t, http.StatusNoContent, a.request(t,
		http.MethodPost, telegramPath+"/test", nil, nil))
	require.Equal(t, []int64{owner}, b.sentTo)
	require.Equal(t, anotherToken, b.sentBy)

	a.change(t, noBot)
	require.Empty(t, b.webhooks)
}

func TestTelegram_ARemovedBotIsGoneHereAndAtTelegram(t *testing.T) {
	b := newBots()
	a := newAPI(t, b)
	remove := func() int {
		return a.request(t, http.MethodDelete, telegramPath, nil, nil)
	}
	a.registerBot(t)
	require.NotEmpty(t, b.webhooks)

	require.Equal(t, http.StatusNoContent, remove())
	require.Equal(t, telegramStatus{}, a.telegram(t))
	require.Empty(t, b.webhooks)
	require.Equal(t, http.StatusNotFound, remove())
	require.Equal(t, http.StatusNotFound, a.request(t,
		http.MethodPost, telegramPath+"/test", nil, nil))
}

func TestTelegram_HearsThatABotIsGoneIfItKeepsTheWebhook(t *testing.T) {
	for name, token := range map[string]string{
		"removed": noBot, "replaced": anotherToken,
	} {
		t.Run(name, func(t *testing.T) {
			b := newBots()
			a := newAPI(t, b)
			code := a.registerBot(t)
			b.refusal = http.StatusBadGateway
			a.change(t, token)

			require.Equal(t, http.StatusGone, b.webhooks[botToken].
				call(t, a, owner, "/start "+code).Code)
		})
	}
}

func TestTelegram_ABotThatSomebodyElseUsesTooKeepsTheirWebhook(t *testing.T) {
	for name, token := range map[string]string{
		"removed": noBot, "replaced": anotherToken,
	} {
		t.Run(name, func(t *testing.T) {
			b := newBots()
			a := newAPI(t, b)
			a.registerBot(t)
			neighbor := a.asNewUser(t)
			code := neighbor.registerBot(t)

			a.change(t, token)
			b.latest = botToken
			b.receive(t, neighbor, owner, "/start "+code)
			require.Equal(t, telegramStatus{Linked: true}, neighbor.telegram(t))
		})
	}
}

func TestTelegram_ABotWithAnUnreadableTokenIsNotKept(t *testing.T) {
	a := newAPI(t, newBots())
	for _, token := range []string{noBot, anotherToken} {
		a.registerBot(t)
		_, err := a.db.Exec(`
			UPDATE telegram_webhooks SET bot_token_enc = 'of another key'`)
		require.NoError(t, err)

		code := a.change(t, token).LinkCode
		require.Equal(t, code, a.telegram(t).LinkCode)
		require.Contains(t,
			a.logs.String(), "failed to delete telegram webhook")
		a.logs.text.Reset()
	}
}

func requireTheSameHereAndAtTelegram(
	t *testing.T,
	a *api,
	stored *memory,
	b *bots,
	token string,
	registered notifications.RegisterTelegramResponse,
) {
	t.Helper()
	want := map[string]webhook{}
	if token != noBot {
		require.True(t, registered.WebhookRegistered)
		want[token] = webhook{
			url:          registered.WebhookURL,
			secret:       stored.bots[a.userID].SecretToken,
			updates:      []string{"message"},
			forgetsOlder: true,
		}
	}
	require.Equal(t, want, b.webhooks)
	require.Equal(t, registered.LinkCode, a.telegram(t).LinkCode)
}

func TestTelegram_OfTwoChangesThatOverlapTheSecondCounts(t *testing.T) {
	const slow = time.Second
	changes := map[string]string{
		"removed":          noBot,
		"registered again": botToken,
		"replaced":         anotherToken,
	}
	for first, firstToken := range changes {
		for second, secondToken := range changes {
			for late, takes := range map[string]delay{
				"request": {request: slow}, "answer": {answer: slow},
			} {
				name := fmt.Sprintf("%s, and %s while the %s is on its way",
					first, second, late)
				t.Run(name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						b, stored := newBots(), remember()
						b.pause = time.Second
						a := apiWith(t, stored, b)
						a.registerBot(t)
						time.Sleep(time.Minute)

						b.next = takes
						var earlier sync.WaitGroup
						earlier.Go(func() { a.change(t, firstToken) })
						time.Sleep(slow / 2)
						registered := a.change(t, secondToken)
						earlier.Wait()

						requireTheSameHereAndAtTelegram(
							t, a, stored, b, secondToken, registered)
					})
				})
			}
		}
	}
}

func TestTelegram_ChangesThatWaitKeepTheirOrder(t *testing.T) {
	const (
		first  = "111111111:SECRET"
		second = "222222222:SECRET"
		third  = "333333333:SECRET"
		last   = "444444444:SECRET"
	)
	synctest.Test(t, func(t *testing.T) {
		b, stored := newBots(), remember()
		a := apiWith(t, stored, b)

		b.next = delay{request: 5 * time.Second}
		var earlier sync.WaitGroup
		for _, token := range []string{first, noBot, second, third, noBot} {
			earlier.Go(func() { a.change(t, token) })
			synctest.Wait()
		}
		registered := a.change(t, last)
		earlier.Wait()

		require.Equal(t, []string{
			"set " + first, "delete " + first,
			"set " + second,
			"set " + third, "delete " + second, "delete " + third,
			"set " + last,
		}, b.history)
		requireTheSameHereAndAtTelegram(t, a, stored, b, last, registered)
	})
}

func TestTelegram_ABotIsNotLostToSomebodyElseWhoRemovesItMeanwhile(
	t *testing.T,
) {
	const slow = time.Second
	synctest.Test(t, func(t *testing.T) {
		b, stored := newBots(), remember()
		a := apiWith(t, stored, b)
		a.registerBot(t)
		neighbor := a.as("neighbor")

		b.next = delay{answer: slow}
		var removal sync.WaitGroup
		removal.Go(func() { a.change(t, noBot) })
		time.Sleep(slow / 2)
		registered := neighbor.change(t, botToken)
		removal.Wait()

		requireTheSameHereAndAtTelegram(
			t, neighbor, stored, b, botToken, registered)
	})
}

func closingThePage(after time.Duration, h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page, closePage := context.WithCancel(r.Context())
		time.AfterFunc(after, closePage)
		h.ServeHTTP(w, r.WithContext(page))
	})
}

func TestTelegram_AChangeGoesOnAfterItsPageIsClosed(t *testing.T) {
	for name, token := range map[string]string{
		"removed": noBot, "replaced": anotherToken,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b, stored := newBots(), remember()
				a := apiWith(t, stored, b)
				a.registerBot(t)

				b.next = delay{request: 5 * time.Second}
				a.Handler = closingThePage(time.Second, a.Handler)
				registered := a.change(t, token)

				requireTheSameHereAndAtTelegram(
					t, a, stored, b, token, registered)
			})
		})
	}
}

func TestTelegram_AChangeWaitsForNobodyElseAndNotForever(t *testing.T) {
	const slow, patience = 9 * time.Second, 3 * time.Second
	synctest.Test(t, func(t *testing.T) {
		b := newBots()
		a := apiWith(t, remember(), b)

		b.next = delay{request: slow}
		started := time.Now()
		var earlier sync.WaitGroup
		earlier.Go(func() { a.registerBot(t) })
		synctest.Wait()
		a.as("somebody else").change(t, anotherToken)
		require.Zero(t, time.Since(started))

		impatient, before := *a, a.telegram(t)
		impatient.Handler = middleware.Deadline(patience)(a.Handler)
		for method, body := range map[string]any{
			http.MethodDelete: nil,
			http.MethodPost:   map[string]string{"bot_token": anotherToken},
		} {
			earlier.Go(func() {
				require.Equal(t, http.StatusServiceUnavailable,
					impatient.request(t, method, telegramPath, body, nil))
				require.Equal(t, patience, time.Since(started))
				require.Equal(t, before, a.telegram(t))
			})
			synctest.Wait()
		}

		code := a.registerBot(t)
		require.Equal(t, slow, time.Since(started))
		earlier.Wait()
		require.Equal(t, code, a.telegram(t).LinkCode)
	})
}

func TestTelegram_OnlyABotThatIsLinkedAndNotRefusedGetsAlerts(t *testing.T) {
	const revokedToken = http.StatusUnauthorized
	const blockedByOwner = http.StatusForbidden
	b := newBots()
	a := newAPI(t, b)
	bridge := notifications.NewBridge(a.service, a.logger)
	test := func() int {
		return a.request(t, http.MethodPost, telegramPath+"/test", nil, nil)
	}
	alert := func() (arrivedAt []int64) {
		channels, err := bridge.LoadChannels(t.Context(), a.userID)
		require.NoError(t, err)
		b.sentTo = nil
		for _, ch := range channels {
			require.NoError(t, bridge.SendAlert(t.Context(), ch, "a quake"))
			require.Equal(t, "a quake", b.lastText)
		}
		return b.sentTo
	}
	code := a.registerBot(t)
	require.Empty(t, alert())
	require.Equal(t, http.StatusBadRequest, test())
	b.receive(t, a, owner, "/start "+code)
	require.Equal(t, []int64{owner}, alert())

	for _, b.refusal = range []int{revokedToken, blockedByOwner} {
		require.Equal(t, http.StatusFailedDependency, test())
		require.True(t, a.telegram(t).Invalid)
		require.Empty(t, alert())

		b.refusal = 0
		require.Equal(t, http.StatusNoContent, test())
		require.False(t, a.telegram(t).Invalid)
		require.Equal(t, []int64{owner}, alert())
	}

	b.refusal = http.StatusTooManyRequests
	require.Equal(t, http.StatusFailedDependency, test())
	require.False(t, a.telegram(t).Invalid)

	b.refusal = revokedToken
	require.Equal(t, http.StatusFailedDependency, test())
	a.registerBot(t)
	require.False(t, a.telegram(t).Invalid)
}
