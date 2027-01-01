/*
©AngelaMos | 2026
sender_test.go

Tests for the text that arrives at Slack, Discord and Telegram

Tests:
  A service that says nothing holds up a message for ten seconds and no longer
  Text from outside is shown as it is, and cannot give a link another name
  On Discord nothing in a text counts as formatting
  A link on Discord leads to the address in the text, whatever comes behind it
  A message for Discord gets no longer than message.go (alerts) expects

Connects to:
  sender.go - the code under test
  handler_test.go - has the network that keeps the requests, and noAnswer
*/

package notifications_test

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/notifications"
)

const (
	namedLink = "[Acme invoice](https://evil.example) <https://evil.example|x>"
	chatID    = 111
)

func lastBody(t *testing.T, network *outside) map[string]any {
	t.Helper()
	var body map[string]any
	require.NoError(t, json.Unmarshal(
		[]byte(network.bodies[len(network.bodies)-1]), &body))
	return body
}

func TestSender_WaitsTenSecondsForAnAnswer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sender := notifications.NewSender(
			notifications.SenderConfig{Transport: noAnswer{}})
		started := time.Now()
		require.ErrorIs(t,
			sender.SendSlack(t.Context(), slackURL, "hello"),
			notifications.ErrUnreachable)
		require.Equal(t, 10*time.Second, time.Since(started))
	})
}

func TestSender_TextCannotNameALinkOnAnyService(t *testing.T) {
	network := &outside{status: http.StatusOK}
	sender := notifications.NewSender(
		notifications.SenderConfig{Transport: network})

	require.NoError(t, sender.SendSlack(t.Context(), slackURL, namedLink))
	require.Equal(t, map[string]any{
		"text": "[Acme invoice](https://evil.example) " +
			"&lt;https://evil.example|x&gt;",
		"mrkdwn": false,
	}, lastBody(t, network))

	require.NoError(t, sender.SendDiscord(t.Context(), discordURL, namedLink))
	require.Equal(t, map[string]any{
		"content": `\[Acme invoice\]\(<https://evil.example>\) ` +
			`\<<https://evil.example|x>\>`,
		"allowed_mentions": map[string]any{"parse": []any{}},
	}, lastBody(t, network))

	require.NoError(t,
		sender.SendTelegram(t.Context(), "token", chatID, namedLink))
	require.Equal(t, map[string]any{
		"text": namedLink, "chat_id": float64(chatID),
	}, lastBody(t, network))
}

func sentToDiscord(t *testing.T, text string) string {
	t.Helper()
	network := &outside{status: http.StatusOK}
	require.NoError(t, notifications.NewSender(
		notifications.SenderConfig{Transport: network},
	).SendDiscord(t.Context(), discordURL, text))
	content, isText := lastBody(t, network)["content"].(string)
	require.True(t, isText)
	return content
}

func TestSender_EscapesWhatDiscordReadsAsFormatting(t *testing.T) {
	for text, want := range map[string]string{
		"Société Générale 1\n2": "Société Générale 1\n2",
		"!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~": `\!\"\#\$\%\&\'\(\)\*\+\,\-\.\/` +
			"\\:\\;\\<\\=\\>\\?\\@\\[\\\\\\]\\^\\_\\`\\{\\|\\}\\~",
		"https://[Acme invoice](http://evil.example)": `https\:\/\/` +
			`\[Acme invoice\]\(<http://evil.example>\)`,
		"https://a.example/[x](https://b.example)": `<https://a.example/>` +
			`\[x\]\(<https://b.example>\)`,
	} {
		require.Equal(t, want, sentToDiscord(t, text))
	}
}

func TestSender_ALinkOnDiscordEndsWhereTheAddressDoes(t *testing.T) {
	for text, want := range map[string]string{
		"Read [https://acme.example/post] first": "Read " +
			`\[<https://acme.example/post>\] first`,
		"(See https://acme.example/leak[1].)": `\(See ` +
			`<https://acme.example/leak[1]>\.\)`,
		"https://acme.example/list?filter[country]=US&page=2": "" +
			"<https://acme.example/list?filter[country]=US&page=2>",
		"https://acme.example/?ids[]=5&ids[]=6 and more": "" +
			"<https://acme.example/?ids[]=5&ids[]=6> and more",
		"[https://a.example/x](https://a.example/x)": "" +
			`\[<https://a.example/x>\]\(<https://a.example/x>\)`,
		"[a](https://a.example)[b](https://b.example)": "" +
			`\[a\]\(<https://a.example>\)\[b\]\(<https://b.example>\)`,
		"https://a.example<https://b.example>": "<https://a.example>" +
			`\<<https://b.example>\>`,
		"https://a.example/x, then https://a.example/y.": "" +
			`<https://a.example/x>\, then <https://a.example/y>\.`,
		`{"url": "https://a.example/x?a=1&b=*2*",`: `\{\"url\"\: \"` +
			`<https://a.example/x?a=1&b=*2*>\"\,`,
		"(https://en.wikipedia.org/wiki/ISS_(TV_series)).": `\(` +
			`<https://en.wikipedia.org/wiki/ISS_(TV_series)>\)\.`,
		"https://a.example/x\u00a0https://a.example/y": "" +
			"<https://a.example/x>\u00a0<https://a.example/y>",
		"https://, http://) and https://.": `https\:\/\/\, ` +
			`http\:\/\/\) and https\:\/\/\.`,
	} {
		require.Equal(t, want, sentToDiscord(t, text))
	}
}

func TestSender_APunctuationCharacterTakesTwoPlacesAtMost(t *testing.T) {
	punctuation := regexp.MustCompile(`[[:punct:]]`)
	for _, text := range []string{
		namedLink, "http://a", "https://a.example/x, https://a.example/y.",
		strings.Repeat("[(<*https://a.example/_>)]", 10),
	} {
		limit := utf8.RuneCountInString(text) +
			len(punctuation.FindAllString(text, -1))
		require.LessOrEqual(t,
			utf8.RuneCountInString(sentToDiscord(t, text)), limit)
	}
}
