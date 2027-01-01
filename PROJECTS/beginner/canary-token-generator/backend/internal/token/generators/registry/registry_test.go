/*
©AngelaMos | 2026
registry_test.go

Tests that all generators have to pass together

Some of them send requests through the real token service and handler, with a
store that has one token or none.

Tests:
  Every token type has a generator, and mysql gets the configured address
  No artifact and no answer names the project or still has a placeholder
  docx, pdf, envfile and mysql tokens answer like an ID that does not exist
  Under /k/ every type does
  The description of the web bug fits the picture that is served

Connects to:
  registry.go - the code under test
  service.go (token), handler.go (token) - answer the requests
  types.go (token) - has the description
*/

package registry_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"image"
	_ "image/jpeg"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/registry"
)

const testBaseURL = "https://canary.example.com"

func TestBuild_RegistersWebbug(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	g, ok := reg[token.TypeWebbug]
	require.True(t, ok, "expected webbug generator registered")
	require.NotNil(t, g)
	require.Equal(t, token.TypeWebbug, g.Type())
}

func TestBuild_RegistersSlowRedirect(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	g, ok := reg[token.TypeSlowRedirect]
	require.True(t, ok, "expected slowredirect generator registered")
	require.NotNil(t, g)
	require.Equal(t, token.TypeSlowRedirect, g.Type())
}

func TestBuild_RegistersDocx(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	g, ok := reg[token.TypeDocx]
	require.True(t, ok, "expected docx generator registered")
	require.NotNil(t, g)
	require.Equal(t, token.TypeDocx, g.Type())
}

func TestBuild_RegistersPDF(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	g, ok := reg[token.TypePDF]
	require.True(t, ok, "expected pdf generator registered")
	require.NotNil(t, g)
	require.Equal(t, token.TypePDF, g.Type())
}

func TestBuild_RegistersKubeconfig(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	g, ok := reg[token.TypeKubeconfig]
	require.True(t, ok, "expected kubeconfig generator registered")
	require.NotNil(t, g)
	require.Equal(t, token.TypeKubeconfig, g.Type())
}

func TestBuild_RegistersEnvfile(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	g, ok := reg[token.TypeEnvfile]
	require.True(t, ok, "expected envfile generator registered")
	require.NotNil(t, g)
	require.Equal(t, token.TypeEnvfile, g.Type())
}

func TestBuild_RegistersMySQL(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	g, ok := reg[token.TypeMySQL]
	require.True(t, ok, "expected mysql generator registered")
	require.NotNil(t, g)
	require.Equal(t, token.TypeMySQL, g.Type())
}

func TestBuild_UnknownTypeReturnsZeroValue(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	g, ok := reg["nonexistent-type"]
	require.False(t, ok, "unknown type must not be present")
	require.Nil(t, g, "map zero value for missing key must be nil interface")
}

func TestBuild_MySQLUsesConfiguredPublicAddress(t *testing.T) {
	reg := registry.Build(registry.Config{
		BaseURL:         testBaseURL,
		MySQLPublicHost: "canary.example.com",
		MySQLPublicPort: 13306,
	})
	g, ok := reg[token.TypeMySQL]
	require.True(t, ok)

	tok := &token.Token{ID: "abc", Type: token.TypeMySQL}
	art, err := g.Generate(context.Background(), tok, testBaseURL)
	require.NoError(t, err)
	require.Equal(
		t,
		"mysql://canary_abc@canary.example.com:13306/internal_db",
		art.ConnectionString,
		"mysql connection string must reflect configured public host:port",
	)
}

func sampleToken(kind token.Type) *token.Token {
	tok := &token.Token{ID: "abcdefghijkl", Type: kind, Enabled: true}
	if kind == token.TypeSlowRedirect {
		tok.Metadata = json.RawMessage(
			`{"destination_url":"https://example.org/"}`,
		)
	}
	return tok
}

func readableContent(t *testing.T, art token.Artifact) string {
	t.Helper()
	if !bytes.HasPrefix(art.Content, []byte("PK")) {
		return art.URL + art.ConnectionString + string(art.Content)
	}
	archive, err := zip.NewReader(
		bytes.NewReader(art.Content),
		int64(len(art.Content)),
	)
	require.NoError(t, err)
	var out strings.Builder
	for _, f := range archive.File {
		rc, oErr := f.Open()
		require.NoError(t, oErr)
		body, rErr := io.ReadAll(rc)
		require.NoError(t, rErr)
		require.NoError(t, rc.Close())
		out.Write(body)
	}
	return out.String()
}

func TestBuild_NothingAnIntruderSeesNamesTheProject(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	for kind, gen := range reg {
		t.Run(string(kind), func(t *testing.T) {
			tok := sampleToken(kind)
			art, err := gen.Generate(context.Background(), tok, testBaseURL)
			require.NoError(t, err)
			seen := readableContent(t, art)
			if kind != token.TypeMySQL {
				_, resp, tErr := gen.Trigger(
					context.Background(),
					tok,
					httptest.NewRequest(http.MethodGet, "/c/"+tok.ID, nil),
				)
				require.NoError(t, tErr)
				seen += string(resp.Body)
			}
			for _, mark := range []string{
				"AngelaMos", ".tmpl", "template.html", "HONEY",
			} {
				require.NotContains(t, seen, mark)
			}
		})
	}
}

type singleTokenRepo struct {
	token.ServiceRepository
	tok *token.Token
}

func (r singleTokenRepo) GetByID(
	_ context.Context,
	id string,
) (*token.Token, error) {
	if r.tok == nil || r.tok.ID != id {
		return nil, token.ErrNotFound
	}
	return r.tok, nil
}

func answer(
	t *testing.T,
	stored *token.Token,
	path string,
) *httptest.ResponseRecorder {
	t.Helper()
	svc := token.NewService(
		singleTokenRepo{tok: stored},
		token.MapRegistry(registry.Build(registry.Config{
			BaseURL: testBaseURL,
		})),
		token.ServiceConfig{BaseURL: testBaseURL},
	)
	h := token.NewHandler(
		svc, nil, nil, nil, nil, slog.New(slog.DiscardHandler), true,
	)
	r := chi.NewRouter()
	h.RegisterTriggerRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	return w
}

func TestBuild_QuietTokensAnswerLikeAnUnknownID(t *testing.T) {
	const (
		tokenID  = "abcdefghijkl"
		webPath  = "/c/" + tokenID
		kubePath = "/k/" + tokenID + "/api/v1/pods"
	)
	quiet := []token.Type{
		token.TypeDocx, token.TypePDF, token.TypeEnvfile, token.TypeMySQL,
	}
	for path, kinds := range map[string][]token.Type{
		webPath: quiet,
		kubePath: append(
			[]token.Type{
				token.TypeKubeconfig, token.TypeWebbug, token.TypeSlowRedirect,
			},
			quiet...,
		),
	} {
		unknown := answer(t, nil, path)
		for _, kind := range kinds {
			t.Run(string(kind)+path, func(t *testing.T) {
				known := answer(t, sampleToken(kind), path)

				require.Equal(t, unknown.Code, known.Code)
				require.Equal(t, unknown.Header(), known.Header())
				require.Equal(t, unknown.Body.Bytes(), known.Body.Bytes())
			})
		}
	}
}

func TestBuild_WebbugDescriptionMatchesTheServedImage(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	_, resp, err := reg[token.TypeWebbug].Trigger(
		context.Background(),
		sampleToken(token.TypeWebbug),
		httptest.NewRequest(http.MethodGet, "/c/abcdefghijkl", nil),
	)
	require.NoError(t, err)
	served, format, err := image.DecodeConfig(bytes.NewReader(resp.Body))
	require.NoError(t, err)

	descriptors := token.TypeDescriptors(true)
	at := slices.IndexFunc(descriptors, func(d token.TypeDescriptor) bool {
		return d.Type == token.TypeWebbug
	})
	require.GreaterOrEqual(t, at, 0)
	description := descriptors[at].Description

	require.Contains(t, description, strings.ToUpper(format))
	require.Equal(
		t,
		served.Width > 1 && served.Height > 1,
		strings.Contains(description, "visible"),
		"served %dx%d, described as %q",
		served.Width, served.Height, description,
	)
}

func TestBuild_AllSevenGeneratorsRegistered(t *testing.T) {
	reg := registry.Build(registry.Config{BaseURL: testBaseURL})
	require.Len(
		t,
		reg,
		7,
		"every token type needs a generator",
	)

	for _, ty := range []token.Type{
		token.TypeWebbug,
		token.TypeSlowRedirect,
		token.TypeDocx,
		token.TypePDF,
		token.TypeKubeconfig,
		token.TypeEnvfile,
		token.TypeMySQL,
	} {
		_, ok := reg[ty]
		require.True(t, ok, "type %q must be registered", ty)
	}
}
