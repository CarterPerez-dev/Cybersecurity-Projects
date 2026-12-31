/*
©AngelaMos | 2026
generator_test.go

Tests for the .env file and for the event of a hit

Tests:
  The file has the trigger URL once, and a random INTERNAL_METRICS_TOKEN
  The recipes are those in include_keys, and unknown names are skipped
  Metadata that cannot be used gives aws and db
  The sections are shuffled, and nearly every file is different
  A hit gets the GIF, and its event has the method, path and query string

Connects to:
  generator.go - the code under test
  registry_test.go - checks who the event says has come
*/

package envfile_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/envfile"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/pixel"
)

const (
	testBaseURL              = "https://canary.example.com"
	envfileContentTypeMIME   = "text/plain; charset=utf-8"
	defaultFilenameValue     = ".env"
	cacheControlNoStoreValue = "no-store, no-cache, must-revalidate, max-age=0"
	pragmaNoCacheValue       = "no-cache"
	gifByteLength            = 43
)

func newEnvfileToken(id string) *token.Token {
	return &token.Token{
		ID:           id,
		ManageID:     "manage-" + id,
		Type:         token.TypeEnvfile,
		Memo:         "unit test envfile",
		AlertChannel: token.ChannelWebhook,
		Enabled:      true,
	}
}

func newEnvfileTokenWithFilename(id, filename string) *token.Token {
	tok := newEnvfileToken(id)
	tok.Filename = &filename
	return tok
}

func newEnvfileTokenWithIncludeKeys(keys []string) *token.Token {
	tok := newEnvfileToken("abc")
	raw, err := json.Marshal(map[string]any{"include_keys": keys})
	if err != nil {
		panic(err)
	}
	tok.Metadata = raw
	return tok
}

func newEnvfileTokenWithRawMetadata(metadata string) *token.Token {
	tok := newEnvfileToken("abc")
	tok.Metadata = json.RawMessage(metadata)
	return tok
}

func envLines(content []byte) []string {
	return strings.Split(string(content), "\n")
}

func TestGenerator_TypeIsEnvfile(t *testing.T) {
	g := envfile.New()
	require.Equal(t, token.TypeEnvfile, g.Type())
}

func TestGenerate_ArtifactKindIsText(t *testing.T) {
	g := envfile.New()
	art, err := g.Generate(
		context.Background(),
		newEnvfileToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	require.Equal(t, generators.KindText, art.Kind)
}

func TestGenerate_ContentTypeIsTextPlain(t *testing.T) {
	g := envfile.New()
	art, err := g.Generate(
		context.Background(),
		newEnvfileToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	require.Equal(t, envfileContentTypeMIME, art.ContentType)
}

func TestGenerate_Filename(t *testing.T) {
	g := envfile.New()

	t.Run("nil Filename defaults to .env", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newEnvfileToken("abc"),
			testBaseURL,
		)
		require.NoError(t, err)
		require.Equal(t, defaultFilenameValue, art.Filename)
	})

	t.Run("empty Filename pointer defaults to .env", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newEnvfileTokenWithFilename("abc", ""),
			testBaseURL,
		)
		require.NoError(t, err)
		require.Equal(t, defaultFilenameValue, art.Filename)
	})

	t.Run("whitespace Filename defaults to .env", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newEnvfileTokenWithFilename("abc", "   "),
			testBaseURL,
		)
		require.NoError(t, err)
		require.Equal(t, defaultFilenameValue, art.Filename)
	})

	t.Run("set Filename is preserved (trimmed)", func(t *testing.T) {
		art, err := g.Generate(
			context.Background(),
			newEnvfileTokenWithFilename("abc", "  .env.production  "),
			testBaseURL,
		)
		require.NoError(t, err)
		require.Equal(t, ".env.production", art.Filename)
	})
}

func TestGenerate_ContainsHeader(t *testing.T) {
	g := envfile.New()
	art, err := g.Generate(
		context.Background(),
		newEnvfileToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	body := string(art.Content)
	require.Contains(t, body, "# Production environment")
	require.Contains(t, body, "NODE_ENV=production")
	require.Contains(t, body, "PORT=8080")
}

func TestGenerate_EmbedsCanaryURL(t *testing.T) {
	g := envfile.New()
	art, err := g.Generate(
		context.Background(),
		newEnvfileToken("token42"),
		testBaseURL,
	)
	require.NoError(t, err)
	body := string(art.Content)
	require.Contains(
		t,
		body,
		"INTERNAL_METRICS_ENDPOINT=https://canary.example.com/c/token42",
		"envfile must contain the canary URL as the INTERNAL_METRICS_ENDPOINT line",
	)
}

func TestGenerate_EmbedsCanaryToken(t *testing.T) {
	g := envfile.New()
	art, err := g.Generate(
		context.Background(),
		newEnvfileToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	body := string(art.Content)
	require.Regexp(
		t,
		`INTERNAL_METRICS_TOKEN=tok_live_[A-Za-z0-9]{32}`,
		body,
		"INTERNAL_METRICS_TOKEN must follow the tok_live_ + 32-alnum format",
	)
}

func TestGenerate_TriggerURLTrailingSlashTrim(t *testing.T) {
	g := envfile.New()

	artA, err := g.Generate(
		context.Background(),
		newEnvfileToken("tk1"),
		"https://canary.example.com",
	)
	require.NoError(t, err)
	artB, err := g.Generate(
		context.Background(),
		newEnvfileToken("tk1"),
		"https://canary.example.com/",
	)
	require.NoError(t, err)

	require.Contains(
		t,
		string(artA.Content),
		"INTERNAL_METRICS_ENDPOINT=https://canary.example.com/c/tk1",
	)
	require.Contains(
		t,
		string(artB.Content),
		"INTERNAL_METRICS_ENDPOINT=https://canary.example.com/c/tk1",
	)
}

func TestGenerate_DefaultIncludeKeysAreAWSAndDB(t *testing.T) {
	g := envfile.New()
	art, err := g.Generate(
		context.Background(),
		newEnvfileToken("abc"),
		testBaseURL,
	)
	require.NoError(t, err)
	body := string(art.Content)
	require.Contains(
		t,
		body,
		"AWS_ACCESS_KEY_ID=",
		"default include_keys should include aws",
	)
	require.Contains(
		t,
		body,
		"DATABASE_URL=postgres://",
		"default include_keys should include db",
	)
	require.NotContains(
		t,
		body,
		"STRIPE_SECRET_KEY=",
		"default include_keys must NOT include stripe",
	)
	require.NotContains(
		t,
		body,
		"GITHUB_TOKEN=",
		"default include_keys must NOT include github",
	)
}

func TestGenerate_IncludeKeysFromMetadata(t *testing.T) {
	g := envfile.New()
	tok := newEnvfileTokenWithIncludeKeys([]string{"stripe", "github"})

	art, err := g.Generate(context.Background(), tok, testBaseURL)
	require.NoError(t, err)
	body := string(art.Content)
	require.Contains(t, body, "STRIPE_SECRET_KEY=")
	require.Contains(t, body, "GITHUB_TOKEN=")
	require.NotContains(t, body, "AWS_ACCESS_KEY_ID=")
	require.NotContains(t, body, "DATABASE_URL=postgres://")
}

func TestGenerate_UnknownKeyInMetadataSkipped(t *testing.T) {
	g := envfile.New()
	tok := newEnvfileTokenWithIncludeKeys(
		[]string{"aws", "nonexistent", "stripe"},
	)

	art, err := g.Generate(context.Background(), tok, testBaseURL)
	require.NoError(t, err)
	body := string(art.Content)
	require.Contains(t, body, "AWS_ACCESS_KEY_ID=")
	require.Contains(t, body, "STRIPE_SECRET_KEY=")
	require.NotContains(t, body, "nonexistent")
}

func TestGenerate_MalformedMetadataFallsBackToDefaults(t *testing.T) {
	g := envfile.New()

	cases := []struct {
		name     string
		metadata string
	}{
		{"empty raw", ""},
		{"invalid json", "{not valid"},
		{"include_keys is not array", `{"include_keys": "aws"}`},
		{"include_keys is null", `{"include_keys": null}`},
		{"include_keys is empty array", `{"include_keys": []}`},
		{"missing include_keys field", `{"other_field": "value"}`},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			tok := newEnvfileTokenWithRawMetadata(tc.metadata)
			art, err := g.Generate(context.Background(), tok, testBaseURL)
			require.NoError(t, err)
			body := string(art.Content)
			require.Contains(
				t,
				body,
				"AWS_ACCESS_KEY_ID=",
				"malformed metadata must fall back to aws default",
			)
			require.Contains(
				t,
				body,
				"DATABASE_URL=postgres://",
				"malformed metadata must fall back to db default",
			)
		})
	}
}

func TestGenerate_IncludeKeysFiltersEmptyStrings(t *testing.T) {
	g := envfile.New()
	tok := newEnvfileTokenWithIncludeKeys(
		[]string{"", "  ", "aws"},
	)
	art, err := g.Generate(context.Background(), tok, testBaseURL)
	require.NoError(t, err)
	require.Contains(t, string(art.Content), "AWS_ACCESS_KEY_ID=")
}

func TestGenerate_IncludeKeysAllWhitespaceFallsBackToDefaults(t *testing.T) {
	g := envfile.New()
	tok := newEnvfileTokenWithIncludeKeys([]string{"", "  "})
	art, err := g.Generate(context.Background(), tok, testBaseURL)
	require.NoError(t, err)
	body := string(art.Content)
	require.Contains(t, body, "AWS_ACCESS_KEY_ID=")
	require.Contains(t, body, "DATABASE_URL=postgres://")
}

func TestGenerate_SectionShuffleProducesVariableOrder(t *testing.T) {
	g := envfile.New()
	tok := newEnvfileTokenWithIncludeKeys(
		[]string{"aws", "stripe", "github", "db"},
	)

	canaryPositions := make(map[int]struct{})
	for range 30 {
		art, err := g.Generate(context.Background(), tok, testBaseURL)
		require.NoError(t, err)
		lines := envLines(art.Content)
		for i, line := range lines {
			if strings.HasPrefix(line, "INTERNAL_METRICS_ENDPOINT=") {
				canaryPositions[i] = struct{}{}
				break
			}
		}
	}
	require.Greater(
		t,
		len(canaryPositions),
		1,
		"shuffle must place the canary section at varying positions across 30 invocations",
	)
}

func TestGenerate_DistinctInvocationsProduceDistinctOutputs(t *testing.T) {
	g := envfile.New()
	seen := make(map[string]struct{})
	for range 10 {
		art, err := g.Generate(
			context.Background(),
			newEnvfileToken("abc"),
			testBaseURL,
		)
		require.NoError(t, err)
		seen[string(art.Content)] = struct{}{}
	}
	require.Greater(
		t,
		len(seen),
		8,
		"random bait + random canary token + shuffle should produce near-unique outputs",
	)
}

func TestGenerate_TokenIDDoesNotLeakOutsideCanaryLine(t *testing.T) {
	g := envfile.New()
	art, err := g.Generate(
		context.Background(),
		newEnvfileToken("uniqueprobe"),
		testBaseURL,
	)
	require.NoError(t, err)
	body := string(art.Content)
	require.Equal(
		t,
		1,
		strings.Count(body, "uniqueprobe"),
		"token id must appear exactly once (in the canary URL), never in bait lines",
	)
}

func TestTrigger_ReturnsGIFLikeWebbug(t *testing.T) {
	g := envfile.New()
	tok := newEnvfileToken("abc")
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

func TestTrigger_RecordsWhatTheClientAskedFor(t *testing.T) {
	g := envfile.New()
	r := httptest.NewRequest(
		http.MethodPost,
		"/c/abc/api/v1/series%00?api_key=tok_live_stolen",
		nil,
	)

	evt, _, err := g.Trigger(context.Background(), newEnvfileToken("abc"), r)
	require.NoError(t, err)
	require.JSONEq(t, `{
		"request_method": "POST",
		"request_path": "/c/abc/api/v1/series\ufffd",
		"request_query": "api_key=tok_live_stolen"
	}`, string(evt.Extra))
}

func TestTrigger_ResponseBodyIsIndependentCopyPerCall(t *testing.T) {
	g := envfile.New()
	tok := newEnvfileToken("abc")
	r := httptest.NewRequest(http.MethodGet, "/c/abc", nil)

	_, resp1, err := g.Trigger(context.Background(), tok, r)
	require.NoError(t, err)
	_, resp2, err := g.Trigger(context.Background(), tok, r)
	require.NoError(t, err)

	resp1.Body[0] = 0x00
	require.Equal(t, byte(0x47), resp2.Body[0])
}
