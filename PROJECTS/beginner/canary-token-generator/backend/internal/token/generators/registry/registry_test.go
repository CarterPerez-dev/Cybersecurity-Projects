/*
©AngelaMos | 2026
registry_test.go

Tests that all generators have to pass together

Some of them send requests through the real token service and handler, with a
store that has one token or none.

Tests:
  Every type that the API offers has a generator, and mysql gets the
    configured address
  pdf is disabled from the first base URL on for which no PDF can be made
  The form shows the name that a file gets if nobody types one
  No artifact and no answer names the project or still has a placeholder
  A hit has the address that the proxy has seen, the User-Agent and the Referer
  docx, pdf, envfile and mysql tokens answer like an ID that does not exist
  Under /k/ every type does
  The description of the web bug fits the picture that is served

Connects to:
  registry.go - the code under test
  service.go (token), handler.go (token) - answer the requests
  types.go (token) - has the description
  form-state.ts - has the names for the form
  proxy.go - sends a request through a proxy
*/

package registry_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	_ "image/jpeg"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/testutil"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/registry"
)

const testBaseURL = "https://canary.example.com"

func TestBuild_HasTheGeneratorOfEveryTypeOnOffer(t *testing.T) {
	reg := registry.Build(registry.Config{})
	offered := token.TypeDescriptors(nil)

	require.Len(t, reg, len(offered))
	for _, descriptor := range offered {
		generator, ok := reg[descriptor.Type]
		require.True(t, ok, "%s has no generator", descriptor.Type)
		require.Equal(t, descriptor.Type, generator.Type())
	}
}

func TestDisabled_IsPDFExactlyIfNoneCanBeMade(t *testing.T) {
	const longest = 61
	for _, length := range []int{longest, longest + 1} {
		t.Run(strconv.Itoa(length), func(t *testing.T) {
			cfg := registry.Config{MySQLEnabled: true}
			cfg.BaseURL = "https://" +
				strings.Repeat("a", length-len("https://"))

			_, err := registry.Build(cfg)[token.TypePDF].Generate(
				context.Background(), sampleToken(token.TypePDF), cfg.BaseURL,
			)
			for _, spelling := range []string{cfg.BaseURL, cfg.BaseURL + "/"} {
				cfg.BaseURL = spelling
				disabled := registry.Disabled(cfg)
				if err == nil {
					require.Empty(t, disabled)
					continue
				}
				require.Len(t, disabled, 1)
				require.Contains(
					t, disabled[token.TypePDF],
					"at most "+strconv.Itoa(longest)+" characters",
				)
			}
			require.Equal(t, length > longest, err != nil)
		})
	}
}

func TestBuild_MySQLUsesConfiguredPublicAddress(t *testing.T) {
	reg := registry.Build(registry.Config{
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

func TestBuild_TheFormShowsTheNameThatAFileGets(t *testing.T) {
	form, err := fs.ReadFile(
		os.DirFS("../../../../../frontend/src/pages/landing"), "form-state.ts",
	)
	if errors.Is(err, fs.ErrNotExist) {
		t.Skip("the dev container holds backend/ and nothing around it")
	}
	require.NoError(t, err)
	table := regexp.MustCompile(
		`(?s)export const DEFAULT_FILENAME[^{]*\{(.*?)\n\}`,
	).FindSubmatch(form)
	require.NotNil(t, table)
	shown := map[token.Type]string{}
	for _, row := range regexp.MustCompile(`(\w+): '([^']+)'`).
		FindAllSubmatch(table[1], -1) {
		shown[token.Type(row[1])] = string(row[2])
	}

	given := map[token.Type]string{}
	for kind, gen := range registry.Build(registry.Config{}) {
		art, gErr := gen.Generate(
			context.Background(), sampleToken(kind), testBaseURL,
		)
		require.NoError(t, gErr)
		if art.Filename != "" {
			given[kind] = art.Filename
		}
	}

	require.Equal(t, given, shown)
}

func TestBuild_NothingAnIntruderSeesNamesTheProject(t *testing.T) {
	reg := registry.Build(registry.Config{})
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

func TestBuild_EveryHitOverHTTPSaysWhoCame(t *testing.T) {
	const visitor = "203.0.113.50"
	for kind, gen := range registry.Build(registry.Config{}) {
		if kind == token.TypeMySQL {
			continue
		}
		t.Run(string(kind), func(t *testing.T) {
			tok := sampleToken(kind)
			r := httptest.NewRequest(http.MethodGet, "/c/"+tok.ID, nil)
			testutil.ThroughProxy(t, r, visitor)

			nameless, _, err := gen.Trigger(context.Background(), tok, r)
			require.NoError(t, err)
			r.Header.Set("User-Agent", "LibreOffice/24.2")
			r.Header.Set("Referer", "https://victim.example.com/inbox")
			hit, _, err := gen.Trigger(context.Background(), tok, r)
			require.NoError(t, err)

			require.Equal(t, tok.ID, hit.TokenID)
			require.Equal(t, visitor, hit.SourceIP)
			require.Equal(
				t, testutil.Ptr("LibreOffice/24.2"), hit.UserAgent,
			)
			require.Equal(
				t,
				testutil.Ptr("https://victim.example.com/inbox"),
				hit.Referer,
			)
			require.Nil(t, nameless.UserAgent)
			require.Nil(t, nameless.Referer)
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
		token.MapRegistry(registry.Build(registry.Config{})),
		token.ServiceConfig{BaseURL: testBaseURL},
	)
	h := token.NewHandler(
		svc, nil, nil, nil, nil, slog.New(slog.DiscardHandler), nil,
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
	reg := registry.Build(registry.Config{})
	_, resp, err := reg[token.TypeWebbug].Trigger(
		context.Background(),
		sampleToken(token.TypeWebbug),
		httptest.NewRequest(http.MethodGet, "/c/abcdefghijkl", nil),
	)
	require.NoError(t, err)
	served, format, err := image.DecodeConfig(bytes.NewReader(resp.Body))
	require.NoError(t, err)

	descriptors := token.TypeDescriptors(nil)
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
