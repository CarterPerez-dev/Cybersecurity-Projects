// ©AngelaMos | 2026
// webhook.go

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
