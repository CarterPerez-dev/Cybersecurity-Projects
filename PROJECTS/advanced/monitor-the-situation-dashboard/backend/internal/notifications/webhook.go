/*
©AngelaMos | 2026
webhook.go

Checks that a webhook URL leads to Slack or Discord

The backend sends the request, so any other URL could reach into the network
behind it. Only https URLs on the hosts in webhookHosts pass, and none with a
port or a user name.

Connects to:
  service.go - checks a URL before it is stored
  sender.go - checks it again before every request
*/

package notifications

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/core"
)

var webhookHosts = map[string][]string{
	ChannelTypeSlack: {"hooks.slack.com", "hooks.slack-gov.com"},
	ChannelTypeDiscord: {
		"discord.com",
		"discordapp.com",
		"ptb.discord.com",
		"canary.discord.com",
	},
}

func validateWebhookURL(channelType, raw string) error {
	hosts := webhookHosts[channelType]
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" ||
		!slices.Contains(hosts, strings.ToLower(u.Hostname())) {
		return core.ValidationError(fmt.Sprintf(
			"webhook_url must be an https URL on %s",
			strings.Join(hosts, ", "),
		))
	}
	return nil
}
