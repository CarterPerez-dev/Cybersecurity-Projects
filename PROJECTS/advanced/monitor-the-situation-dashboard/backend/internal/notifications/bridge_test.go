/*
©AngelaMos | 2026
bridge_test.go

Tests for the way of an alert from the engine to Slack, Discord and Telegram

The channels are in a Postgres in a container, and a fake transport answers in
place of the services, so no request leaves the machine.

Tests:
  A 429, a 5xx or no answer is worth a retry, a deleted webhook is not
  A channel whose service refuses it gets no more alerts, but a 403 from Slack or
    Discord, a 429, a 502 and a 400 do not count as a refusal
  LoadChannels decrypts nothing, so an unreadable channel does not stop the rest,
    and a bot that cannot be loaded does not either
  The text of an alert cannot mention anybody on Slack or Discord
  Neither the history of the alerts nor the log contains a webhook URL or a token

Connects to:
  bridge.go, sender.go, service.go - the code under test
  engine.go - delivers the alert of the last test
  handler_test.go, telegram_test.go - have the fakes and helpers
  testdb.go - starts Postgres and Redis
*/

package notifications_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/cenkalti/backoff/v4"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/notifications"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

type fixedRules struct {
	alerts.Repository
	rules []alerts.Rule
}

func (f fixedRules) ListAll(context.Context) ([]alerts.Rule, error) {
	return f.rules, nil
}

func isPermanent(err error) bool {
	var permanent *backoff.PermanentError
	return errors.As(err, &permanent)
}

func TestBridge_OnlyTemporaryFailuresAreWorthARetry(t *testing.T) {
	cases := map[string]struct {
		network   *outside
		permanent bool
	}{
		"deleted webhook": {&outside{status: http.StatusNotFound}, true},
		"rate limited": {
			&outside{status: http.StatusTooManyRequests},
			false,
		},
		"service down": {
			&outside{status: http.StatusInternalServerError},
			false,
		},
		"no connection": {&outside{err: errors.New("i/o timeout")}, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			a := newAPI(t, tc.network)
			ch := alerts.Channel{
				ID: a.store(
					t, notifications.ChannelTypeDiscord, discordURL),
				UserID: a.userID,
				Type:   notifications.ChannelTypeDiscord,
			}
			err := notifications.NewBridge(a.service, a.logger).
				SendAlert(t.Context(), ch, "hello")

			require.Error(t, err)
			require.Equal(t, tc.permanent, isPermanent(err))
			require.NotContains(t, err.Error(), "SECRET")
		})
	}
}

func TestBridge_AChannelThatRefusesAlertsGetsNoMore(t *testing.T) {
	const slack, discord = notifications.ChannelTypeSlack,
		notifications.ChannelTypeDiscord
	webhooks := map[string]string{slack: slackURL, discord: discordURL}
	network := &outside{}
	a := newAPI(t, network)
	bridge := notifications.NewBridge(a.service, a.logger)

	for name, tc := range map[string]struct {
		channelType string
		status      int
		refused     bool
	}{
		"Slack webhook removed":     {slack, http.StatusNotFound, true},
		"Slack channel archived":    {slack, http.StatusGone, true},
		"Slack restricts posting":   {slack, http.StatusForbidden, false},
		"Discord webhook deleted":   {discord, http.StatusNotFound, true},
		"Discord token replaced":    {discord, http.StatusUnauthorized, true},
		"Discord blocks the server": {discord, http.StatusForbidden, false},
		"Discord is busy":           {discord, http.StatusTooManyRequests, false},
		"Discord is down":           {discord, http.StatusBadGateway, false},
		"Discord got a bad message": {discord, http.StatusBadRequest, false},
	} {
		t.Run(name, func(t *testing.T) {
			ch := alerts.Channel{
				ID:     a.store(t, tc.channelType, webhooks[tc.channelType]),
				UserID: a.userID,
				Type:   tc.channelType,
			}
			network.answer(tc.status)

			require.Error(t, bridge.SendAlert(t.Context(), ch, "hello"))

			require.Equal(t, tc.refused, a.isInvalid(t, ch.ID))
			usable, err := bridge.LoadChannels(t.Context(), a.userID)
			require.NoError(t, err)
			require.Equal(t, !tc.refused, slices.Contains(usable, ch))
		})
	}
}

func TestBridge_DecryptsAChannelOnlyToSend(t *testing.T) {
	network := &outside{status: http.StatusOK}
	a := newAPI(t, network)
	id := a.store(t, notifications.ChannelTypeSlack, slackURL)
	a.enc = encryptor(t, 8)
	unreadable := a.store(t, notifications.ChannelTypeSlack, slackURL)
	bridge := notifications.NewBridge(a.service, a.logger)

	channels, err := bridge.LoadChannels(t.Context(), a.userID)
	require.NoError(t, err)
	require.ElementsMatch(t, []alerts.Channel{
		{ID: id, UserID: a.userID, Type: notifications.ChannelTypeSlack},
		{
			ID: unreadable, UserID: a.userID,
			Type: notifications.ChannelTypeSlack,
		},
	}, channels)

	for _, ch := range channels {
		err := bridge.SendAlert(t.Context(), ch, "hello")
		if ch.ID == id {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, "decrypt")
			require.True(t, isPermanent(err))
		}
	}
	require.Equal(t, []string{slackURL}, network.Requests())
}

func TestBridge_ABotThatCannotBeLoadedHoldsUpNoOtherChannel(t *testing.T) {
	const slack, discord = notifications.ChannelTypeSlack,
		notifications.ChannelTypeDiscord
	stored := remember()
	stored.channels = []notifications.Channel{
		{ID: "1", Type: slack}, {ID: "2", Type: discord},
	}
	stored.failure = errors.New("connection refused")
	a := apiWith(t, stored, nil)

	channels, err := notifications.NewBridge(a.service, a.logger).
		LoadChannels(t.Context(), someone)
	require.NoError(t, err)
	require.Equal(t, []alerts.Channel{
		{ID: "1", UserID: someone, Type: slack},
		{ID: "2", UserID: someone, Type: discord},
	}, channels)
	require.Contains(t, a.logs.String(), "connection refused")
}

func TestBridge_AlertTextCannotMentionAnyone(t *testing.T) {
	const title = "<!channel> @everyone R&D <https://example.com|invoice>"
	network := &outside{status: http.StatusOK}
	a := newAPI(t, network)
	bridge := notifications.NewBridge(a.service, a.logger)
	for channelType, url := range map[string]string{
		notifications.ChannelTypeSlack:   slackURL,
		notifications.ChannelTypeDiscord: discordURL,
	} {
		require.NoError(t, bridge.SendAlert(t.Context(), alerts.Channel{
			ID:     a.store(t, channelType, url),
			UserID: a.userID,
			Type:   channelType,
		}, title))
	}

	for i, url := range network.Requests() {
		var body map[string]any
		require.NoError(t, json.Unmarshal([]byte(network.bodies[i]), &body))
		if url == slackURL {
			require.Equal(t, "&lt;!channel&gt; @everyone R&amp;D "+
				"&lt;https://example.com|invoice&gt;", body["text"])
			continue
		}
		require.Equal(t, `\<\!channel\> \@everyone R\&D `+
			`\<<https://example.com|invoice>\>`, body["content"])
		require.Equal(t,
			map[string]any{"parse": []any{}}, body["allowed_mentions"])
	}
}

func TestFailedCallsLeaveNoSecretInHistoryOrLogs(t *testing.T) {
	a := newAPI(t, &outside{err: errors.New("i/o timeout")})
	a.store(t, notifications.ChannelTypeSlack, slackURL)
	a.store(t, notifications.ChannelTypeDiscord, discordURL)
	a.linkBot(t)

	repo := alerts.NewRepository(a.db)
	rule := alerts.Rule{
		UserID: a.userID, Name: "every entry",
		Topic: string(events.TopicKEVAdded), Enabled: true,
	}
	require.NoError(t, repo.Create(t.Context(), &rule))
	bridge := notifications.NewBridge(a.service, a.logger)
	engine := alerts.NewEngine(alerts.EngineConfig{
		Repo:          fixedRules{repo, []alerts.Rule{rule}},
		Notifier:      bridge,
		Loader:        bridge,
		Cooldowns:     alerts.NewRedisCooldown(testdb.Redis(t)),
		Logger:        a.logger,
		RetryInterval: 1,
		RetryWindow:   1,
	})
	loaded, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, engine.RefreshLoop(loaded), context.Canceled)
	engine.Evaluate(t.Context(), events.Event{
		Topic:   events.TopicKEVAdded,
		Payload: map[string]any{"cveID": "CVE-2026-0001"},
	})
	engine.Wait()
	require.Equal(t, http.StatusNoContent, a.request(t,
		http.MethodDelete, telegramPath, nil, nil))

	var raw []byte
	require.NoError(t, a.db.Get(&raw,
		`SELECT delivery_errors FROM alert_history`))
	var failures map[string]string
	require.NoError(t, json.Unmarshal(raw, &failures))
	require.Len(t, failures, 3)
	require.Contains(t, failures, "telegram:"+a.userID)
	logs := a.logs.String()
	for _, reported := range []string{
		"alerts: deliver failed",
		"failed to auto-register telegram webhook",
		"failed to delete telegram webhook",
	} {
		require.Contains(t, logs, reported)
	}
	require.NotContains(t, string(raw), "SECRET")
	require.NotContains(t, logs, "SECRET")
}
