/*
©AngelaMos | 2026
message.go

Writes the text of the messages that report alerts

compose takes alerts of the same rule. A single one is reported with its
payload as JSON, several become a list with one line each, spread over as many
messages as the length limit asks for. The limit is that of Discord. For Discord
a backslash can go in front of every punctuation character, so those count
twice. A link gets two brackets instead, which take less room. Every message
begins with the rule, the source, the topic and the time, and names the provider
if credits has it.

Connects to:
  engine.go - notify() calls compose and sends the messages
  subject.go - picks the fields of the summary line
  outbox.go - defines the alert type
  sender.go (notifications) - puts the backslashes and brackets into the text
  collectors - their Name constants are the keys of credits
*/

package alerts

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cfradar"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/dshield"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/gdelt"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ioda"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/ransomware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/wikipedia"
)

const (
	maxMessageLength = 2000
	ellipsis         = "..."
)

var credits = map[string]string{
	cfradar.Name:    "Cloudflare Radar, https://radar.cloudflare.com",
	dshield.Name:    "DShield, https://isc.sans.edu",
	gdelt.Name:      "GDELT Project, https://www.gdeltproject.org",
	ioda.Name:       "IODA, https://ioda.inetintel.cc.gatech.edu",
	ransomware.Name: "Ransomware.live, https://www.ransomware.live",
	wikipedia.Name:  "Wikipedia, https://en.wikipedia.org",
}

type message struct {
	text   string
	alerts []alert
}

func compose(alerts []alert) []message {
	if len(alerts) == 0 {
		return nil
	}
	head := header(alerts[0])
	if len(alerts) == 1 {
		text := head
		if summary := alerts[0].summary(); summary != "" {
			text += summary + "\n\n"
		}
		text += alerts[0].details()
		return []message{{text: cut(text, maxMessageLength), alerts: alerts}}
	}

	messages := []message{}
	text, first := head, 0
	room := maxMessageLength - length(head)
	for i, a := range alerts {
		line := cut(a.summary(), room-1) + "\n"
		if length(text+line) > maxMessageLength {
			messages = append(messages,
				message{text: text, alerts: alerts[first:i]})
			text, first = head, i
		}
		text += line
	}
	return append(messages, message{text: text, alerts: alerts[first:]})
}

func header(a alert) string {
	text := fmt.Sprintf("[%s] %s\n\nTopic: %s\nFired: %s\n",
		a.rule.Name, a.event.Source, a.event.Topic,
		a.event.Timestamp.UTC().Format(time.RFC3339))
	if credit, ok := credits[a.event.Source]; ok {
		text += "Source: " + credit + "\n"
	}
	return text + "\n"
}

func (a alert) summary() string {
	return joinFields(a.payload, subjects[a.event.Topic].line)
}

func (a alert) details() string {
	var body strings.Builder
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(a.payload); err != nil {
		return fmt.Sprint(a.payload)
	}
	return strings.TrimSpace(body.String())
}

func length(text string) int {
	n := 0
	for _, r := range text {
		n++
		if r <= unicode.MaxASCII &&
			(unicode.IsPunct(r) || unicode.IsSymbol(r)) {
			n++
		}
	}
	return n
}

func cut(text string, limit int) string {
	if length(text) <= limit {
		return text
	}
	kept := length(ellipsis)
	for i, r := range text {
		kept += length(string(r))
		if kept > limit {
			return text[:i] + ellipsis
		}
	}
	return text
}
