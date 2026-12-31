/*
©AngelaMos | 2026
anthropic.go

Client for the Messages API of Anthropic

Anthropic needs a client of its own, because its API differs from that of
OpenAI: the key is in x-api-key, the system prompt is a field of its own,
max_tokens is required, and the text comes in blocks. A refusal becomes
ErrRefused, which ideate counts apart from the failures.

Connects to:
  provider.go - Factory creates it
  prompt.go - buildPrompt writes the question, parseResult reads the answer
  http.go (ai) - postJSON sends the request
*/

package ai

import (
	"context"
	"net/http"
	"strings"
)

const (
	anthropicMessagesPath = "/messages"
	anthropicVersion      = "2023-06-01"
	headerAPIKey          = "x-api-key"
	headerAnthropicVer    = "anthropic-version"
	stopReasonRefusal     = "refusal"
	contentTypeText       = "text"
)

type anthropicClient struct {
	http    *http.Client
	baseURL string
	model   string
	apiKey  string
}

func newAnthropic(client *http.Client, baseURL, model, apiKey string) *anthropicClient {
	return &anthropicClient{
		http:    client,
		baseURL: strings.TrimRight(baseURL, "/"),
		model:   model,
		apiKey:  apiKey,
	}
}

func (c *anthropicClient) Name() string { return ProviderAnthropic }

type anthropicMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type anthropicRequest struct {
	Model     string             `json:"model"`
	MaxTokens int                `json:"max_tokens"`
	System    string             `json:"system"`
	Messages  []anthropicMessage `json:"messages"`
}

type anthropicResponse struct {
	StopReason string `json:"stop_reason"`
	Content    []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
}

func (c *anthropicClient) Generate(ctx context.Context, req IdeationRequest) (IdeationResult, error) {
	system, user := buildPrompt(req)
	body := anthropicRequest{
		Model:     c.model,
		MaxTokens: defaultMaxTokens,
		System:    system,
		Messages:  []anthropicMessage{{Role: roleUser, Content: user}},
	}
	header := http.Header{}
	header.Set(headerAPIKey, c.apiKey)
	header.Set(headerAnthropicVer, anthropicVersion)
	var resp anthropicResponse
	if err := postJSON(ctx, c.http, c.baseURL+anthropicMessagesPath, header, body, &resp); err != nil {
		return IdeationResult{}, err
	}
	if resp.StopReason == stopReasonRefusal {
		return IdeationResult{}, ErrRefused
	}
	var text strings.Builder
	for _, block := range resp.Content {
		if block.Type == contentTypeText {
			text.WriteString(block.Text)
		}
	}
	return parseResult(text.String())
}
