/*
©AngelaMos | 2026
generator_test.go

Tests for the PDF and for the answer to a hit

Tests:
  The template has the placeholder exactly once, in plain bytes
  The URL takes its place, the length stays, and pdfcpu accepts the result
  No underscore follows the token ID, and a URL that is too long is an error
  The filename is trimmed, and Document.pdf if there is none
  A hit gets the GIF, and each one has its own bytes

Connects to:
  generator.go - the code under test
  template.pdf - is embedded here as well
  registry_test.go - checks the event of a hit
*/

package pdf_test

import (
	"bytes"
	"context"
	_ "embed"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pdfcpu/pdfcpu/pkg/api"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/pdf"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/pixel"
)

//go:embed template/template.pdf
var rawTemplate []byte

const (
	testBaseURL              = "https://canary.example.com"
	placeholderRootLiteral   = "HONEY_TRACK_URL_PADDED_TO_FIXED_WIDTH"
	pdfContentTypeMIME       = "application/pdf"
	defaultFilename          = "Document.pdf"
	cacheControlNoStoreValue = "no-store, no-cache, must-revalidate, max-age=0"
	pragmaNoCacheValue       = "no-cache"
	gifByteLength            = 43
	pdfHeaderPrefix          = "%PDF-"
	pdfTrailer               = "%%EOF\n"
)

func fullPlaceholder() string {
	return placeholderRootLiteral +
		strings.Repeat("_", pdf.PlaceholderLength-len(placeholderRootLiteral))
}

func newPDFToken(id string) *token.Token {
	return &token.Token{
		ID:           id,
		ManageID:     "manage-" + id,
		Type:         token.TypePDF,
		Memo:         "unit test pdf",
		AlertChannel: token.ChannelWebhook,
		Enabled:      true,
	}
}

func newPDFTokenWithFilename(id, filename string) *token.Token {
	tok := newPDFToken(id)
	tok.Filename = &filename
	return tok
}

func TestTemplate_PlaceholderRootIsByteLocatableExactlyOnce(t *testing.T) {
	require.Equal(
		t,
		1,
		bytes.Count(rawTemplate, []byte(placeholderRootLiteral)),
		"template must contain the placeholder root exactly once as literal bytes",
	)
}

func TestTemplate_FullPlaceholderIsByteLocatableExactlyOnce(t *testing.T) {
	full := fullPlaceholder()
	require.Len(
		t,
		full,
		pdf.PlaceholderLength,
		"derived placeholder must be %d bytes",
		pdf.PlaceholderLength,
	)
	require.Equal(
		t,
		1,
		bytes.Count(rawTemplate, []byte(full)),
		"template must contain the full %d-byte placeholder exactly once as literal bytes (not encoded inside a Flate stream)",
		pdf.PlaceholderLength,
	)
}

func TestTemplate_StartsWithPDFHeader(t *testing.T) {
	require.True(
		t,
		bytes.HasPrefix(rawTemplate, []byte(pdfHeaderPrefix)),
		"template must start with %q",
		pdfHeaderPrefix,
	)
}

func TestTemplate_EndsWithEOFMarker(t *testing.T) {
	require.True(
		t,
		bytes.HasSuffix(rawTemplate, []byte(pdfTrailer)),
		"template must end with %q",
		pdfTrailer,
	)
}

func TestTemplate_PdfcpuValidates(t *testing.T) {
	require.NoError(
		t,
		api.Validate(
			context.Background(),
			bytes.NewReader(rawTemplate),
			nil,
			nil,
		),
		"template must pass pdfcpu validation",
	)
}

func TestGenerator_TypeIsPDF(t *testing.T) {
	g := pdf.New()
	require.Equal(t, token.TypePDF, g.Type())
}

func TestGenerate_ArtifactKindIsFile(t *testing.T) {
	g := pdf.New()
	art, err := g.Generate(
		context.Background(),
		newPDFToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	require.Equal(t, generators.KindFile, art.Kind)
}

func TestGenerate_ContentTypeIsPDFMIME(t *testing.T) {
	g := pdf.New()
	art, err := g.Generate(
		context.Background(),
		newPDFToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	require.Equal(t, pdfContentTypeMIME, art.ContentType)
}

func TestGenerate_Filename(t *testing.T) {
	g := pdf.New()

	t.Run("nil Filename defaults to Document.pdf", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newPDFToken("abc"),
			testBaseURL,
		)
		require.NoError(t, err)
		require.Equal(t, defaultFilename, art.Filename)
	})

	t.Run(
		"empty Filename pointer defaults to Document.pdf",
		func(t *testing.T) {
			art, err := g.Generate(
				context.Background(),
				newPDFTokenWithFilename("abc", ""),
				testBaseURL,
			)
			require.NoError(t, err)
			require.Equal(t, defaultFilename, art.Filename)
		},
	)

	t.Run(
		"whitespace-only Filename defaults to Document.pdf",
		func(t *testing.T) {
			art, err := g.Generate(
				context.Background(),
				newPDFTokenWithFilename("abc", "   "),
				testBaseURL,
			)
			require.NoError(t, err)
			require.Equal(t, defaultFilename, art.Filename)
		},
	)

	t.Run("set Filename is preserved (trimmed)", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newPDFTokenWithFilename("abc", "  Q4-Plan.pdf  "),
			testBaseURL,
		)
		require.NoError(t, err)
		require.Equal(t, "Q4-Plan.pdf", art.Filename)
	})
}

func TestGenerate_TriggerURL(t *testing.T) {
	g := pdf.New()

	t.Run("base URL trailing slash trimmed", func(t *testing.T) {
		artA, err := g.Generate(
			context.Background(),
			newPDFToken("tk1"),
			"https://canary.example.com",
		)
		require.NoError(t, err)
		artB, err := g.Generate(
			context.Background(),
			newPDFToken("tk1"),
			"https://canary.example.com/",
		)
		require.NoError(t, err)

		require.Contains(
			t,
			string(artA.Content),
			"https://canary.example.com/c/tk1",
		)
		require.Contains(
			t,
			string(artB.Content),
			"https://canary.example.com/c/tk1",
		)
	})

	t.Run("base URL subpath preserved", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newPDFToken("tk2"),
			"https://example.com/canary",
		)
		require.NoError(t, err)
		require.Contains(
			t,
			string(art.Content),
			"https://example.com/canary/c/tk2",
		)
	})

	t.Run(
		"different token ids produce distinct outputs",
		func(t *testing.T) {
			artA, err := g.Generate(
				context.Background(),
				newPDFToken("aaa"),
				testBaseURL,
			)
			require.NoError(t, err)
			artB, err := g.Generate(
				context.Background(),
				newPDFToken("bbb"),
				testBaseURL,
			)
			require.NoError(t, err)
			require.NotEqual(t, artA.Content, artB.Content)
		},
	)
}

func TestGenerate_LengthUnchanged(t *testing.T) {
	g := pdf.New()
	art, err := g.Generate(
		context.Background(),
		newPDFToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	require.Len(
		t,
		art.Content,
		len(rawTemplate),
		"output byte length must equal template byte length so xref offsets remain valid",
	)
}

func TestGenerate_ContainsTriggerURL(t *testing.T) {
	g := pdf.New()
	art, err := g.Generate(
		context.Background(),
		newPDFToken("token42"),
		testBaseURL,
	)
	require.NoError(t, err)

	require.True(
		t,
		bytes.Contains(
			art.Content,
			[]byte("https://canary.example.com/c/token42"),
		),
		"output must contain the canary trigger URL after substitution",
	)
}

func TestGenerate_ByteAfterTokenIDIsNotUnderscore(t *testing.T) {
	g := pdf.New()
	art, err := g.Generate(
		context.Background(),
		newPDFToken("token42"),
		testBaseURL,
	)
	require.NoError(t, err)

	urlPrefix := testBaseURL + "/c/token42"
	idx := bytes.Index(art.Content, []byte(urlPrefix))
	require.GreaterOrEqual(
		t,
		idx,
		0,
		"trigger URL prefix must be present in PDF output",
	)
	after := art.Content[idx+len(urlPrefix)]
	require.NotEqual(
		t,
		byte('_'),
		after,
		"byte immediately after the token id must not be underscore — "+
			"otherwise Acrobat fetches /c/token42____ and the canary silently "+
			"no-ops on lookup",
	)
}

func TestGenerate_PlaceholderRemoved(t *testing.T) {
	g := pdf.New()
	art, err := g.Generate(
		context.Background(),
		newPDFToken("xyz"),
		testBaseURL,
	)
	require.NoError(t, err)

	require.False(
		t,
		bytes.Contains(art.Content, []byte(placeholderRootLiteral)),
		"placeholder root must be fully substituted out of the output",
	)
}

func TestGenerate_TooLongURL_ReturnsError(t *testing.T) {
	g := pdf.New()

	overLongID := strings.Repeat("x", pdf.PlaceholderLength)
	_, err := g.Generate(
		context.Background(),
		newPDFToken(overLongID),
		testBaseURL,
	)
	require.Error(t, err)
	require.ErrorIs(t, err, pdf.ErrTriggerURLTooLong)
}

func TestGenerate_BoundaryURL_AtPlaceholderLength_Succeeds(t *testing.T) {
	g := pdf.New()

	base := "http://x"
	prefix := base + "/c/"
	idLen := pdf.PlaceholderLength - len(prefix)
	require.Positive(
		t,
		idLen,
		"test base+/c/ must leave room for at least one id char",
	)
	id := strings.Repeat("a", idLen)

	art, err := g.Generate(
		context.Background(),
		newPDFToken(id),
		base,
	)
	require.NoError(
		t,
		err,
		"URL whose length exactly equals placeholder length must succeed (no padding needed)",
	)
	require.True(
		t,
		bytes.Contains(art.Content, []byte(prefix+id)),
		"boundary URL must be present in output",
	)
}

func TestGenerate_PdfcpuValidates(t *testing.T) {
	g := pdf.New()
	art, err := g.Generate(
		context.Background(),
		newPDFToken("validate-me"),
		testBaseURL,
	)
	require.NoError(t, err)
	require.NoError(
		t,
		api.Validate(
			context.Background(),
			bytes.NewReader(art.Content),
			nil,
			nil,
		),
		"output PDF must remain valid after placeholder substitution",
	)
}

func TestGenerate_OutputDifferentFromTemplate(t *testing.T) {
	g := pdf.New()
	art, err := g.Generate(
		context.Background(),
		newPDFToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	require.NotEqual(
		t,
		rawTemplate,
		art.Content,
		"output must differ from template after substitution",
	)
}

func TestGenerate_SubstitutionAtSamePlaceholderPosition(t *testing.T) {
	g := pdf.New()
	art, err := g.Generate(
		context.Background(),
		newPDFToken("position-check"),
		testBaseURL,
	)
	require.NoError(t, err)

	placeholderOffset := bytes.Index(
		rawTemplate,
		[]byte(placeholderRootLiteral),
	)
	require.GreaterOrEqual(t, placeholderOffset, 0)

	urlOffset := bytes.Index(
		art.Content,
		[]byte("https://canary.example.com/c/position-check"),
	)
	require.Equal(
		t,
		placeholderOffset,
		urlOffset,
		"trigger URL must occupy the same byte offset the placeholder did",
	)
}

func TestTrigger_ReturnsGIFLikeWebbug(t *testing.T) {
	g := pdf.New()
	tok := newPDFToken("abc")
	r := httptest.NewRequest(http.MethodGet, "/c/abc", nil)

	_, resp, err := g.Trigger(context.Background(), tok, r)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, pixel.ContentType, resp.ContentType)
	require.Len(t, resp.Body, gifByteLength)
	require.Equal(t, pixel.Clone(), resp.Body)
	require.Equal(
		t,
		cacheControlNoStoreValue,
		resp.ExtraHeaders["Cache-Control"],
	)
	require.Equal(t, pragmaNoCacheValue, resp.ExtraHeaders["Pragma"])
}

func TestTrigger_ResponseBodyIsIndependentCopyPerCall(t *testing.T) {
	g := pdf.New()
	tok := newPDFToken("abc")
	r := httptest.NewRequest(http.MethodGet, "/c/abc", nil)

	_, resp1, err := g.Trigger(context.Background(), tok, r)
	require.NoError(t, err)
	_, resp2, err := g.Trigger(context.Background(), tok, r)
	require.NoError(t, err)

	resp1.Body[0] = 0x00
	require.Equal(
		t,
		byte(0x47),
		resp2.Body[0],
		"each Trigger call must produce an independent body slice",
	)
}
