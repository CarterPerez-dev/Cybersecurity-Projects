/*
©AngelaMos | 2026
dto.go

Answers of the admin API, for the statistics and the list of tokens

A token in the list is the same Response that its creator got. That includes
the manage link, which can delete the token.

Key exports:
  Stats - Number of tokens and events, and of tokens per type and channel
  TokenListResponse, TokenListPage - One page, and where the next one begins

Connects to:
  handler.go - fills them in
  dto.go (token) - Response is one token in the list
  repository.go (token) - has TypeCount and ChannelCount
*/

package admin

import (
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
)

type Stats struct {
	TokensCount    int64                `json:"tokens_count"`
	EventsCount    int64                `json:"events_count"`
	ByType         []token.TypeCount    `json:"by_type"`
	ByAlertChannel []token.ChannelCount `json:"by_alert_channel"`
}

type TokenListPage struct {
	NextOffset int  `json:"next_offset"`
	HasMore    bool `json:"has_more"`
}

type TokenListResponse struct {
	Tokens []token.Response `json:"tokens"`
	Total  int64            `json:"total"`
	Page   TokenListPage    `json:"page"`
}
