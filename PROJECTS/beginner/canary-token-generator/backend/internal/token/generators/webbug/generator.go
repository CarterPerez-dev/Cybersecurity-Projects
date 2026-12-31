/*
©AngelaMos | 2026
generator.go

Generator for links to a picture that fire whenever the picture is loaded

Trigger answers with asset/pixel.jpg, which is a visible photo of 368x368 in
spite of its name. Another JPEG can take its place. The answer forbids caching,
or a second visit would not reach this server.

Key exports:
  Generator, New - Implements token.Generator for webbug tokens

Connects to:
  registry.go - creates the generator
  types.go (token) - describes the picture in the API
  copy.ts (landing) - describes it to whoever creates a token
  realip.go - finds the visitor's address and makes the headers storable
*/

package webbug

import (
	"bytes"
	"context"
	_ "embed"
	"net/http"
	"strings"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
)

const (
	headerReferer      = "Referer"
	headerCacheControl = "Cache-Control"
	headerPragma       = "Pragma"

	cacheControlNoStore = "no-store, no-cache, must-revalidate, max-age=0"
	pragmaNoCache       = "no-cache"

	triggerPathPrefix = "/c/"

	pixelContentType = "image/jpeg"
)

//go:embed asset/pixel.jpg
var pixelBytes []byte

type Generator struct{}

func New() *Generator { return &Generator{} }

func (g *Generator) Type() token.Type { return token.TypeWebbug }

func (g *Generator) Generate(
	_ context.Context,
	t *token.Token,
	baseURL string,
) (generators.Artifact, error) {
	return generators.Artifact{
		Kind: generators.KindURL,
		URL:  strings.TrimRight(baseURL, "/") + triggerPathPrefix + t.ID,
	}, nil
}

func (g *Generator) Trigger(
	_ context.Context,
	t *token.Token,
	r *http.Request,
) (*event.Event, *generators.TriggerResponse, error) {
	resp := &generators.TriggerResponse{
		StatusCode:  http.StatusOK,
		ContentType: pixelContentType,
		Body:        bytes.Clone(pixelBytes),
		ExtraHeaders: map[string]string{
			headerCacheControl: cacheControlNoStore,
			headerPragma:       pragmaNoCache,
		},
	}

	evt := &event.Event{
		TokenID:   t.ID,
		SourceIP:  middleware.RealIP(r),
		UserAgent: middleware.OptionalHeader(r.UserAgent()),
		Referer:   middleware.OptionalHeader(r.Header.Get(headerReferer)),
	}
	return evt, resp, nil
}
