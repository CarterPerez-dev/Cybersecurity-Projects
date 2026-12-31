/*
©AngelaMos | 2026
generator_test.go

Tests for the Word document and for the answer to a hit

Tests:
  The trigger URL is in the footer and is the target of its external image
  The archive can be read, and only the placeholder differs from the template
  Every entry is deflated, or LibreOffice refuses the document
  The filename is trimmed, and Document.docx if there is none
  A hit gets the GIF, and each one has its own bytes

Connects to:
  generator.go - the code under test
  template.docx - what the result is compared with
  registry_test.go - checks the event of a hit
*/

package docx_test

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/docx"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/pixel"
)

//go:embed template/template.docx
var rawTemplate []byte

const (
	testBaseURL              = "https://canary.example.com"
	placeholderLiteral       = "HONEY_TRACK_URL"
	footerEntryName          = "word/footer2.xml"
	footerRelsEntryName      = "word/_rels/footer2.xml.rels"
	docxContentTypeMIME      = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	defaultFilename          = "Document.docx"
	cacheControlNoStoreValue = "no-store, no-cache, must-revalidate, max-age=0"
	pragmaNoCacheValue       = "no-cache"
	gifByteLength            = 43
)

func newDocxToken(id string) *token.Token {
	return &token.Token{
		ID:           id,
		ManageID:     "manage-" + id,
		Type:         token.TypeDocx,
		Memo:         "unit test docx",
		AlertChannel: token.ChannelWebhook,
		Enabled:      true,
	}
}

func newDocxTokenWithFilename(id, filename string) *token.Token {
	tok := newDocxToken(id)
	tok.Filename = &filename
	return tok
}

func readFooterXML(t *testing.T, archive []byte) []byte {
	t.Helper()
	r, err := zip.NewReader(
		bytes.NewReader(archive),
		int64(len(archive)),
	)
	require.NoError(t, err)
	for _, f := range r.File {
		if f.Name != footerEntryName {
			continue
		}
		rc, oErr := f.Open()
		require.NoError(t, oErr)
		body, rErr := io.ReadAll(rc)
		require.NoError(t, rc.Close())
		require.NoError(t, rErr)
		return body
	}
	t.Fatalf("entry %q not found in zip", footerEntryName)
	return nil
}

func zipEntryBodies(t *testing.T, archive []byte) map[string][]byte {
	t.Helper()
	r, err := zip.NewReader(
		bytes.NewReader(archive),
		int64(len(archive)),
	)
	require.NoError(t, err)
	out := make(map[string][]byte, len(r.File))
	for _, f := range r.File {
		rc, oErr := f.Open()
		require.NoError(t, oErr)
		body, rErr := io.ReadAll(rc)
		require.NoError(t, rc.Close())
		require.NoError(t, rErr)
		out[f.Name] = body
	}
	return out
}

func zipEntryMethods(t *testing.T, archive []byte) map[string]uint16 {
	t.Helper()
	r, err := zip.NewReader(
		bytes.NewReader(archive),
		int64(len(archive)),
	)
	require.NoError(t, err)
	out := make(map[string]uint16, len(r.File))
	for _, f := range r.File {
		out[f.Name] = f.Method
	}
	return out
}

func TestGenerator_TypeIsDocx(t *testing.T) {
	g := docx.New()
	require.Equal(t, token.TypeDocx, g.Type())
}

func TestGenerate_ArtifactKindIsFile(t *testing.T) {
	g := docx.New()
	art, err := g.Generate(
		context.Background(),
		newDocxToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	require.Equal(t, generators.KindFile, art.Kind)
}

func TestGenerate_ContentTypeIsDocxMIME(t *testing.T) {
	g := docx.New()
	art, err := g.Generate(
		context.Background(),
		newDocxToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	require.Equal(t, docxContentTypeMIME, art.ContentType)
}

func TestGenerate_Filename(t *testing.T) {
	g := docx.New()

	t.Run("nil Filename defaults to Document.docx", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newDocxToken("abc"),
			testBaseURL,
		)
		require.NoError(t, err)
		require.Equal(t, defaultFilename, art.Filename)
	})

	t.Run(
		"empty Filename pointer defaults to Document.docx",
		func(t *testing.T) {
			art, err := g.Generate(
				context.Background(),
				newDocxTokenWithFilename("abc", ""),
				testBaseURL,
			)
			require.NoError(t, err)
			require.Equal(t, defaultFilename, art.Filename)
		},
	)

	t.Run(
		"whitespace-only Filename defaults to Document.docx",
		func(t *testing.T) {
			art, err := g.Generate(
				context.Background(),
				newDocxTokenWithFilename("abc", "   "),
				testBaseURL,
			)
			require.NoError(t, err)
			require.Equal(t, defaultFilename, art.Filename)
		},
	)

	t.Run("set Filename is preserved (trimmed)", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newDocxTokenWithFilename("abc", "  Q4-Plan.docx  "),
			testBaseURL,
		)
		require.NoError(t, err)
		require.Equal(t, "Q4-Plan.docx", art.Filename)
	})
}

func TestGenerate_TriggerURL(t *testing.T) {
	g := docx.New()

	t.Run("base URL trailing slash trimmed", func(t *testing.T) {
		artA, err := g.Generate(
			context.Background(),
			newDocxToken("tk1"),
			"https://canary.example.com",
		)
		require.NoError(t, err)
		artB, err := g.Generate(
			context.Background(),
			newDocxToken("tk1"),
			"https://canary.example.com/",
		)
		require.NoError(t, err)

		bodyA := readFooterXML(t, artA.Content)
		bodyB := readFooterXML(t, artB.Content)
		require.Contains(t, string(bodyA), "https://canary.example.com/c/tk1")
		require.Contains(t, string(bodyB), "https://canary.example.com/c/tk1")
	})

	t.Run("base URL subpath preserved", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newDocxToken("tk2"),
			"https://example.com/canary",
		)
		require.NoError(t, err)
		body := readFooterXML(t, art.Content)
		require.Contains(t, string(body), "https://example.com/canary/c/tk2")
	})

	t.Run("different token ids produce distinct outputs", func(t *testing.T) {
		artA, err := g.Generate(
			context.Background(),
			newDocxToken("aaa"),
			testBaseURL,
		)
		require.NoError(t, err)
		artB, err := g.Generate(
			context.Background(),
			newDocxToken("bbb"),
			testBaseURL,
		)
		require.NoError(t, err)
		require.NotEqual(t, artA.Content, artB.Content)
	})
}

func TestGenerate_OutputIsValidZip(t *testing.T) {
	g := docx.New()
	art, err := g.Generate(
		context.Background(),
		newDocxToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)

	r, zErr := zip.NewReader(
		bytes.NewReader(art.Content),
		int64(len(art.Content)),
	)
	require.NoError(t, zErr, "generated docx must parse as a zip archive")
	require.NotEmpty(t, r.File, "zip must contain at least one entry")
}

func TestGenerate_FooterContainsTriggerURL(t *testing.T) {
	g := docx.New()
	art, err := g.Generate(
		context.Background(),
		newDocxToken("token42"),
		testBaseURL,
	)
	require.NoError(t, err)

	body := readFooterXML(t, art.Content)
	require.Contains(
		t,
		string(body),
		"https://canary.example.com/c/token42",
		"footer must reference the canary trigger URL after substitution",
	)
}

func TestGenerate_FooterImageIsLinkedToTheTriggerURL(t *testing.T) {
	art, err := docx.New().Generate(
		context.Background(),
		newDocxToken("token42"),
		testBaseURL,
	)
	require.NoError(t, err)

	var rels struct {
		Relationships []struct {
			ID         string `xml:"Id,attr"`
			Type       string `xml:"Type,attr"`
			Target     string `xml:"Target,attr"`
			TargetMode string `xml:"TargetMode,attr"`
		} `xml:"Relationship"`
	}
	parts := zipEntryBodies(t, art.Content)
	require.NoError(t, xml.Unmarshal(parts[footerRelsEntryName], &rels))
	require.Len(t, rels.Relationships, 1)
	image := rels.Relationships[0]
	require.True(t, strings.HasSuffix(image.Type, "/image"))
	require.Equal(t, "External", image.TargetMode)
	require.Equal(t, "https://canary.example.com/c/token42", image.Target)
	require.Contains(
		t,
		string(parts[footerEntryName]),
		`<a:blip r:link="`+image.ID+`"/>`,
		"the footer must draw the linked image or readers never fetch it",
	)
}

func TestGenerate_OnlyThePlaceholderChanges(t *testing.T) {
	art, err := docx.New().Generate(
		context.Background(),
		newDocxToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)

	templateBodies := zipEntryBodies(t, rawTemplate)
	outputBodies := zipEntryBodies(t, art.Content)
	require.Len(t, outputBodies, len(templateBodies))
	for name, tmplBody := range templateBodies {
		require.Equal(
			t,
			strings.ReplaceAll(
				string(tmplBody),
				placeholderLiteral,
				testBaseURL+"/c/abc",
			),
			string(outputBodies[name]),
			name,
		)
	}
}

func TestGenerate_EveryEntryIsDeflated(t *testing.T) {
	art, err := docx.New().Generate(
		context.Background(),
		newDocxToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)

	for source, archive := range map[string][]byte{
		"template": rawTemplate,
		"artifact": art.Content,
	} {
		for name, method := range zipEntryMethods(t, archive) {
			require.Equal(t, zip.Deflate, method,
				"%s: %s: zip.Writer adds a data descriptor to every entry, "+
					"and LibreOffice refuses a stored entry that has one",
				source, name)
		}
	}
}

func TestTrigger_ReturnsGIFLikeWebbug(t *testing.T) {
	g := docx.New()
	tok := newDocxToken("abc")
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
	g := docx.New()
	tok := newDocxToken("abc")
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
