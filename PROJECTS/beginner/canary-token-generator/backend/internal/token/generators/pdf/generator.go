/*
©AngelaMos | 2026
generator.go

Generator for PDF files with the trigger URL in the open action of their page

Generate writes the trigger URL over the placeholder in template.pdf. The length
must not change, or the offsets inside the PDF are wrong. So a shorter URL is
filled up to 76 bytes with ?p=___, or with underscores alone if one or two bytes
are missing, and a longer one is an error. A hit is answered with the 1x1 GIF.

Key exports:
  Generator, New - Implements token.Generator for pdf tokens
  PlaceholderLength, ErrTriggerURLTooLong - The 76 bytes, and what exceeds them
  MaxBaseURLLength - What they leave for the base URL

Connects to:
  registry.go - creates the generator, and disables pdf if the base URL is longer
  main.go (buildpdftemplate) - writes the template
  handler.go (token) - cuts underscores off the end of a token ID
  pixel.go (token) - PixelResponse() is the answer
*/

package pdf

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/middleware"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
)

const (
	headerReferer = "Referer"

	triggerPathPrefix = "/c/"

	placeholderRoot = "HONEY_TRACK_URL_PADDED_TO_FIXED_WIDTH"

	PlaceholderLength = 76
	MaxBaseURLLength  = PlaceholderLength - len(triggerPathPrefix) -
		token.IDLength

	padChar = "_"

	queryPadPrefix = "?p="

	contentType     = "application/pdf"
	defaultFilename = "Document.pdf"
)

var ErrTriggerURLTooLong = errors.New(
	"pdf: trigger URL exceeds placeholder length",
)

//go:embed template/template.pdf
var pdfTemplate []byte

var placeholder = placeholderRoot +
	strings.Repeat(padChar, PlaceholderLength-len(placeholderRoot))

type Generator struct{}

func New() *Generator { return &Generator{} }

func (g *Generator) Type() token.Type { return token.TypePDF }

func (g *Generator) Generate(
	_ context.Context,
	t *token.Token,
	baseURL string,
) (generators.Artifact, error) {
	triggerURL := strings.TrimRight(baseURL, "/") + triggerPathPrefix + t.ID

	if len(triggerURL) > PlaceholderLength {
		return generators.Artifact{}, fmt.Errorf(
			"%w: url=%d max=%d",
			ErrTriggerURLTooLong,
			len(triggerURL),
			PlaceholderLength,
		)
	}

	padded := padTriggerURL(triggerURL)

	out := bytes.Replace(
		pdfTemplate,
		[]byte(placeholder),
		[]byte(padded),
		1,
	)

	if len(out) != len(pdfTemplate) {
		return generators.Artifact{}, fmt.Errorf(
			"pdf: substitution changed byte length (was %d, now %d)",
			len(pdfTemplate),
			len(out),
		)
	}
	if !bytes.Contains(out, []byte(triggerURL)) {
		return generators.Artifact{}, fmt.Errorf(
			"pdf: substitution did not embed trigger URL",
		)
	}

	return generators.Artifact{
		Kind:        generators.KindFile,
		Filename:    resolveFilename(t.Filename),
		Content:     out,
		ContentType: contentType,
	}, nil
}

func (g *Generator) Trigger(
	_ context.Context,
	t *token.Token,
	r *http.Request,
) (*event.Event, *generators.TriggerResponse, error) {
	evt := &event.Event{
		TokenID:   t.ID,
		SourceIP:  middleware.RealIP(r),
		UserAgent: middleware.OptionalHeader(r.UserAgent()),
		Referer:   middleware.OptionalHeader(r.Header.Get(headerReferer)),
	}
	return evt, token.PixelResponse(), nil
}

func resolveFilename(name *string) string {
	if name == nil {
		return defaultFilename
	}
	trimmed := strings.TrimSpace(*name)
	if trimmed == "" {
		return defaultFilename
	}
	return trimmed
}

func padTriggerURL(triggerURL string) string {
	needed := PlaceholderLength - len(triggerURL)
	switch {
	case needed == 0:
		return triggerURL
	case needed >= len(queryPadPrefix):
		return triggerURL + queryPadPrefix +
			strings.Repeat(padChar, needed-len(queryPadPrefix))
	default:
		return triggerURL + strings.Repeat(padChar, needed)
	}
}
