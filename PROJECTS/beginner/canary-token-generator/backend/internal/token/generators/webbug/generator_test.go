/*
©AngelaMos | 2026
generator_test.go

Tests for the link and for the answer to a request

Tests:
  The link is the base URL with /c/ and the token ID
  The answer is a JPEG that is not cached, and each one has its own bytes

Connects to:
  generator.go - the code under test
  registry_test.go - checks the event of a hit
*/

package webbug_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/webbug"
)

const (
	cacheControlNoStore = "no-store, no-cache, must-revalidate, max-age=0"
	pragmaNoCache       = "no-cache"
	pixelContentType    = "image/jpeg"
	jpegSOI0            = 0xff
	jpegSOI1            = 0xd8
)

func newWebbugToken(id string) *token.Token {
	return &token.Token{
		ID:           id,
		ManageID:     "manage-" + id,
		Type:         token.TypeWebbug,
		Memo:         "unit test webbug",
		AlertChannel: token.ChannelWebhook,
		Enabled:      true,
	}
}

func TestGenerator_TypeIsWebbug(t *testing.T) {
	g := webbug.New()
	require.Equal(t, token.TypeWebbug, g.Type())
}

func TestGenerate_ReturnsURLArtifact(t *testing.T) {
	cases := []struct {
		name    string
		baseURL string
		id      string
		wantURL string
	}{
		{
			name:    "no trailing slash",
			baseURL: "https://canary.example.com",
			id:      "abc123",
			wantURL: "https://canary.example.com/c/abc123",
		},
		{
			name:    "trailing slash trimmed",
			baseURL: "https://canary.example.com/",
			id:      "xyz999",
			wantURL: "https://canary.example.com/c/xyz999",
		},
		{
			name:    "subpath base URL preserved",
			baseURL: "https://example.com/canary",
			id:      "p7",
			wantURL: "https://example.com/canary/c/p7",
		},
	}

	g := webbug.New()
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			art, err := g.Generate(
				context.Background(),
				newWebbugToken(tc.id),
				tc.baseURL,
			)
			require.NoError(t, err)
			require.Equal(t, generators.KindURL, art.Kind)
			require.Equal(t, tc.wantURL, art.URL)
		})
	}
}

func TestTrigger_ResponseIsEmbeddedJPEG(t *testing.T) {
	g := webbug.New()
	tok := newWebbugToken("abc")
	r := httptest.NewRequest(http.MethodGet, "/c/abc", nil)

	_, resp, err := g.Trigger(context.Background(), tok, r)
	require.NoError(t, err)
	require.NotNil(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, pixelContentType, resp.ContentType)
	require.NotEmpty(t, resp.Body, "embedded pixel.jpg must not be empty")
	require.Equal(t, jpegSOI0, int(resp.Body[0]),
		"body must begin with JPEG SOI marker 0xff 0xd8")
	require.Equal(t, jpegSOI1, int(resp.Body[1]),
		"body must begin with JPEG SOI marker 0xff 0xd8")
	require.Equal(t, cacheControlNoStore, resp.ExtraHeaders["Cache-Control"])
	require.Equal(t, pragmaNoCache, resp.ExtraHeaders["Pragma"])
}

func TestTrigger_ResponseBodyIsIndependentCopyPerCall(t *testing.T) {
	g := webbug.New()
	tok := newWebbugToken("abc")
	r := httptest.NewRequest(http.MethodGet, "/c/abc", nil)

	_, resp1, err := g.Trigger(context.Background(), tok, r)
	require.NoError(t, err)
	_, resp2, err := g.Trigger(context.Background(), tok, r)
	require.NoError(t, err)

	original := resp2.Body[0]
	resp1.Body[0] = 0x00
	require.Equal(
		t,
		original,
		resp2.Body[0],
		"each Trigger call must produce an independent body slice",
	)
}
