/*
©AngelaMos | 2026
generator.go

Generator for links that fingerprint a browser on the way to another page

Trigger renders template.html, whose script sends the fingerprint and then opens
destination_url from the metadata of the token. That URL comes from a request,
so it has to begin with http:// or https://, and html/template escapes it. The
answer has a Content-Security-Policy of its own, because the one of headers.go
blocks inline scripts in production.

Key exports:
  Generator, New - Implements token.Generator for slowredirect tokens
  ErrMissingDestination, ErrInvalidDestinationScheme - No usable destination

Connects to:
  registry.go - creates the generator
  template.html - the page
  handler.go (token) - HandleFingerprint receives the fingerprint
*/

package slowredirect

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strings"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
)

const (
	headerReferer      = "Referer"
	headerCSP          = "Content-Security-Policy"
	headerCacheControl = "Cache-Control"
	headerPragma       = "Pragma"

	cspOverride         = "default-src 'none'; script-src 'unsafe-inline'; connect-src 'self'"
	cacheControlNoStore = "no-store, no-cache, must-revalidate, max-age=0"
	pragmaNoCache       = "no-cache"
	contentTypeHTML     = "text/html; charset=utf-8"

	triggerPathPrefix     = "/c/"
	fingerprintPathSuffix = "/fingerprint"
	metadataDestKey       = "destination_url"

	schemeHTTP  = "http://"
	schemeHTTPS = "https://"
)

var (
	ErrMissingDestination = errors.New(
		"slowredirect: destination_url missing from token metadata",
	)
	ErrInvalidDestinationScheme = errors.New(
		"slowredirect: destination_url must use http:// or https:// scheme",
	)
)

//go:embed template.html
var templateHTML string

var pageTemplate = template.Must(
	template.New("slowredirect").Parse(templateHTML),
)

type pageData struct {
	Destination    string
	FingerprintURL string
}

type Generator struct{}

func New() *Generator { return &Generator{} }

func (g *Generator) Type() token.Type { return token.TypeSlowRedirect }

func (g *Generator) Generate(
	_ context.Context,
	t *token.Token,
	baseURL string,
) (generators.Artifact, error) {
	dest, err := extractDestination(t.Metadata)
	if err != nil {
		return generators.Artifact{}, err
	}
	url := strings.TrimRight(baseURL, "/") + triggerPathPrefix + t.ID
	return generators.Artifact{
		Kind:           generators.KindURL,
		URL:            url,
		DestinationURL: dest,
	}, nil
}

func (g *Generator) Trigger(
	_ context.Context,
	t *token.Token,
	r *http.Request,
) (*event.Event, *generators.TriggerResponse, error) {
	dest, err := extractDestination(t.Metadata)
	if err != nil {
		return nil, nil, err
	}

	resp, err := renderResponse(dest, t.ID)
	if err != nil {
		return nil, nil, err
	}

	evt := &event.Event{
		TokenID:   t.ID,
		SourceIP:  middleware.RealIP(r),
		UserAgent: middleware.OptionalHeader(r.UserAgent()),
		Referer:   middleware.OptionalHeader(r.Header.Get(headerReferer)),
	}
	return evt, resp, nil
}

func renderResponse(
	destination, tokenID string,
) (*generators.TriggerResponse, error) {
	data := pageData{
		Destination:    destination,
		FingerprintURL: triggerPathPrefix + tokenID + fingerprintPathSuffix,
	}
	var body bytes.Buffer
	if err := pageTemplate.Execute(&body, data); err != nil {
		return nil, fmt.Errorf("render slowredirect template: %w", err)
	}
	return &generators.TriggerResponse{
		StatusCode:  http.StatusOK,
		ContentType: contentTypeHTML,
		Body:        body.Bytes(),
		ExtraHeaders: map[string]string{
			headerCSP:          cspOverride,
			headerCacheControl: cacheControlNoStore,
			headerPragma:       pragmaNoCache,
		},
	}, nil
}

func extractDestination(metadata json.RawMessage) (string, error) {
	if len(metadata) == 0 {
		return "", ErrMissingDestination
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(metadata, &m); err != nil {
		return "", fmt.Errorf("parse token metadata: %w", err)
	}
	raw, ok := m[metadataDestKey]
	if !ok {
		return "", ErrMissingDestination
	}
	var dest string
	if err := json.Unmarshal(raw, &dest); err != nil {
		return "", fmt.Errorf("parse destination_url: %w", err)
	}
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return "", ErrMissingDestination
	}
	lower := strings.ToLower(dest)
	if !strings.HasPrefix(lower, schemeHTTP) &&
		!strings.HasPrefix(lower, schemeHTTPS) {
		return "", ErrInvalidDestinationScheme
	}
	return dest, nil
}
