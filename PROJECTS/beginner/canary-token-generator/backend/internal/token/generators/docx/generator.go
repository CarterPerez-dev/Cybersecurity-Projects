/*
©AngelaMos | 2026
generator.go

Generator for Word documents whose footer links an image on this server

Generate copies the embedded template.docx and writes the trigger URL in place
of HONEY_TRACK_URL, which the footer has in a field and as the target of its
image. A program that loads the image sets off the token. Trigger returns the
event for that request, and the 1x1 GIF as the answer.

Key exports:
  Generator, New - Implements token.Generator for docx tokens

Connects to:
  registry.go - creates the generator
  main.go (builddocxtemplate) - writes the template
  pixel.go (token) - PixelResponse() is the answer
  realip.go - finds the visitor's address and makes the headers storable
*/

package docx

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"io"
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

	placeholder = "HONEY_TRACK_URL"

	contentType     = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	defaultFilename = "Document.docx"
)

//go:embed template/template.docx
var docxTemplate []byte

type Generator struct{}

func New() *Generator { return &Generator{} }

func (g *Generator) Type() token.Type { return token.TypeDocx }

func (g *Generator) Generate(
	_ context.Context,
	t *token.Token,
	baseURL string,
) (generators.Artifact, error) {
	triggerURL := strings.TrimRight(baseURL, "/") + triggerPathPrefix + t.ID

	patched, err := patchTemplate(docxTemplate, triggerURL)
	if err != nil {
		return generators.Artifact{}, err
	}

	return generators.Artifact{
		Kind:        generators.KindFile,
		Filename:    resolveFilename(t.Filename),
		Content:     patched,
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

func patchTemplate(template []byte, triggerURL string) ([]byte, error) {
	in, err := zip.NewReader(bytes.NewReader(template), int64(len(template)))
	if err != nil {
		return nil, fmt.Errorf("docx: parse template: %w", err)
	}

	var out bytes.Buffer
	w := zip.NewWriter(&out)
	for _, f := range in.File {
		rc, oErr := f.Open()
		if oErr != nil {
			return nil, fmt.Errorf("docx: open %s: %w", f.Name, oErr)
		}
		body, rErr := io.ReadAll(rc)
		cErr := rc.Close()
		if rErr != nil {
			return nil, fmt.Errorf("docx: read %s: %w", f.Name, rErr)
		}
		if cErr != nil {
			return nil, fmt.Errorf("docx: close %s: %w", f.Name, cErr)
		}

		fw, hErr := w.Create(f.Name)
		if hErr != nil {
			return nil, fmt.Errorf("docx: create %s: %w", f.Name, hErr)
		}
		if _, wErr := fw.Write(bytes.ReplaceAll(
			body,
			[]byte(placeholder),
			[]byte(triggerURL),
		)); wErr != nil {
			return nil, fmt.Errorf("docx: write %s: %w", f.Name, wErr)
		}
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("docx: close zip writer: %w", err)
	}
	return out.Bytes(), nil
}
