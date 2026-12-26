// ©AngelaMos | 2026
// message.go

package alerts

import (
	"encoding/json"
	"fmt"
	"time"
	"unicode/utf8"
)

const (
	// Discord refuses anything longer. Slack and Telegram accept more.
	maxMessageLength = 2000
	ellipsis         = "..."
)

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
	room := maxMessageLength - utf8.RuneCountInString(head)
	for i, a := range alerts {
		line := cut(a.summary(), room-1) + "\n"
		if utf8.RuneCountInString(text+line) > maxMessageLength {
			messages = append(messages,
				message{text: text, alerts: alerts[first:i]})
			text, first = head, i
		}
		text += line
	}
	return append(messages, message{text: text, alerts: alerts[first:]})
}

func header(a alert) string {
	return fmt.Sprintf("[%s] %s\n\nTopic: %s\nFired: %s\n\n",
		a.rule.Name, a.event.Source, a.event.Topic,
		a.event.Timestamp.UTC().Format(time.RFC3339))
}

func (a alert) summary() string {
	return joinFields(a.payload, subjects[a.event.Topic].line)
}

func (a alert) details() string {
	body, err := json.MarshalIndent(a.payload, "", "  ")
	if err != nil {
		return fmt.Sprint(a.payload)
	}
	return string(body)
}

func cut(text string, limit int) string {
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	return string([]rune(text)[:limit-len(ellipsis)]) + ellipsis
}
