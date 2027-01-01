/*
©AngelaMos | 2026
handler_test.go

Tests for the handlers, with fakes for storage, events and generators

Tests:
  A refused request is a 400, a failing database a 500 and a line in the log
  Answers have their times in UTC, and no trigger URL for a mysql token
  A hit is recorded for every method and path, also after the client hung up
  An unknown ID, a failing generator and a hanging database all give the GIF
  Only JSON objects count as a fingerprint, and only up to a few kilobytes
  The manage page gets its events in pages, and a failed query is a 500
  The link in an alert opens the page but cannot delete the token

Connects to:
  handler.go, dto.go - the code under test
  service_test.go - has fakeRepo
*/

package token_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/event"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators"
	"github.com/CarterPerez-dev/cybersecurity-projects/canary-token-generator/backend/internal/token/generators/pixel"
)

type triggerGen struct {
	tokenType  token.Type
	artifact   generators.Artifact
	resp       *generators.TriggerResponse
	evt        *event.Event
	triggerErr error
}

func (g *triggerGen) Type() token.Type { return g.tokenType }

func (g *triggerGen) Generate(
	_ context.Context,
	_ *token.Token,
	_ string,
) (generators.Artifact, error) {
	return g.artifact, nil
}

func (g *triggerGen) Trigger(
	_ context.Context,
	_ *token.Token,
	_ *http.Request,
) (*event.Event, *generators.TriggerResponse, error) {
	return g.evt, g.resp, g.triggerErr
}

type recordingEvents struct {
	tokens []*token.Token
	events []*event.Event
}

func (r *recordingEvents) Record(
	ctx context.Context,
	t *token.Token,
	e *event.Event,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.tokens = append(r.tokens, t)
	r.events = append(r.events, e)
	return nil
}

func quietHandlerLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func newWebbugHandler(
	t *testing.T,
	gen token.Generator,
) (*token.Handler, *fakeRepo, *recordingEvents) {
	t.Helper()
	repo := newFakeRepo()
	rec := &recordingEvents{}
	svc := token.NewService(
		repo,
		token.MapRegistry{
			token.TypeWebbug:     gen,
			token.TypeKubeconfig: gen,
		},
		token.ServiceConfig{
			BaseURL:   "https://canary.example.com",
			ManageURL: "https://canary.example.com",
		},
	)
	return token.NewHandler(
		svc,
		rec,
		nil,
		nil,
		nil,
		quietHandlerLogger(),
		false,
	), repo, rec
}

func TestGetTypes_Returns7Types(t *testing.T) {
	svc := token.NewService(newFakeRepo(), token.MapRegistry{},
		token.ServiceConfig{BaseURL: "https://x.test"})
	h := token.NewHandler(svc, nil, nil, nil, nil, quietHandlerLogger(), false)

	r := chi.NewRouter()
	h.RegisterAPIRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/tokens/types", nil))

	require.Equal(t, http.StatusOK, w.Code)
	var body struct {
		Success bool                   `json:"success"`
		Data    []token.TypeDescriptor `json:"data"`
	}
	require.NoError(t, json.NewDecoder(w.Body).Decode(&body))
	require.True(t, body.Success)
	require.Len(t, body.Data, 7)
}

func TestCreateToken_HappyPath(t *testing.T) {
	gen := &triggerGen{
		tokenType: token.TypeWebbug,
		artifact: generators.Artifact{
			Kind: generators.KindURL, URL: "https://canary.example.com/c/x",
		},
	}
	h, _, _ := newWebbugHandler(t, gen)

	r := chi.NewRouter()
	h.RegisterAPIRoutes(r)

	body := strings.NewReader(`{
		"type":"webbug","memo":"m","alert_channel":"webhook",
		"webhook_url":"https://example.com/h","cf_turnstile_response":"t",
		"metadata":{}
	}`)
	req := httptest.NewRequest(http.MethodPost, "/tokens", body)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusCreated, w.Code)

	var resp struct {
		Success bool `json:"success"`
		Data    struct {
			Token    token.Response     `json:"token"`
			Artifact token.ArtifactJSON `json:"artifact"`
		} `json:"data"`
	}
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	require.True(t, resp.Success)
	require.Equal(t, token.TypeWebbug, resp.Data.Token.Type)
	require.NotEmpty(t, resp.Data.Token.ID)
	require.Contains(t, resp.Data.Token.TriggerURL, "/c/")
	require.Contains(t, resp.Data.Token.ManageURL, "/m/")
	require.Equal(t, "url", resp.Data.Artifact.Kind)
}

func TestCreateToken_BadJSON(t *testing.T) {
	gen := &triggerGen{tokenType: token.TypeWebbug}
	h, _, _ := newWebbugHandler(t, gen)

	r := chi.NewRouter()
	h.RegisterAPIRoutes(r)

	req := httptest.NewRequest(
		http.MethodPost,
		"/tokens",
		strings.NewReader(`{not json`),
	)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "BAD_JSON")
}

func TestCreateToken_ValidationFailure(t *testing.T) {
	gen := &triggerGen{tokenType: token.TypeWebbug}
	h, _, _ := newWebbugHandler(t, gen)

	r := chi.NewRouter()
	h.RegisterAPIRoutes(r)

	body := strings.NewReader(
		`{"type":"webbug","memo":"m","cf_turnstile_response":"t"}`,
	)
	req := httptest.NewRequest(http.MethodPost, "/tokens", body)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "VALIDATION_ERROR")
}

func postToken(
	t *testing.T,
	h *token.Handler,
	body string,
) *httptest.ResponseRecorder {
	t.Helper()
	r := chi.NewRouter()
	h.RegisterAPIRoutes(r)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(
		http.MethodPost, "/tokens", strings.NewReader(body),
	))
	return w
}

func TestCreateToken_RefusedWebhookURLIsABadRequest(t *testing.T) {
	repo := newFakeRepo()
	svc := token.NewService(
		repo,
		token.MapRegistry{token.TypeWebbug: &triggerGen{}},
		token.ServiceConfig{
			ValidateWebhook: func(context.Context, string) error {
				return errors.New("intranet.example -> 10.1.2.3")
			},
		},
	)
	h := token.NewHandler(svc, nil, nil, nil, nil, quietHandlerLogger(), false)

	w := postToken(t, h, `{"type":"webbug","alert_channel":"webhook",`+
		`"webhook_url":"https://intranet.example/hook"}`)

	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "webhook_url")
	require.NotContains(t, w.Body.String(), "10.1.2.3",
		"the answer must not reveal what internal names resolve to")
	require.Empty(t, repo.inserted)
}

func TestCreateToken_OnlyDataErrorsAreTheCallersFault(t *testing.T) {
	for name, tc := range map[string]struct {
		insertErr error
		want      int
		logged    bool
	}{
		"value Postgres refuses": {
			&pgconn.PgError{Code: "22021"}, http.StatusBadRequest, false,
		},
		"disk is full": {
			&pgconn.PgError{Code: "53100"}, http.StatusInternalServerError, true,
		},
		"connection is gone": {
			io.ErrUnexpectedEOF, http.StatusInternalServerError, true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFakeRepo()
			repo.insertErr = tc.insertErr
			svc := token.NewService(
				repo,
				token.MapRegistry{token.TypeWebbug: &triggerGen{}},
				token.ServiceConfig{},
			)
			var log strings.Builder
			h := token.NewHandler(
				svc, nil, nil, nil, nil,
				slog.New(slog.NewTextHandler(&log, nil)), false,
			)

			w := postToken(t, h, `{"type":"webbug","alert_channel":"webhook",`+
				`"webhook_url":"https://example.com/h"}`)

			require.Equal(t, tc.want, w.Code, w.Body.String())
			require.Equal(
				t, tc.logged, strings.Contains(log.String(), "level=ERROR"),
			)
		})
	}
}

func TestCreateToken_MySQLNeedsTheListener(t *testing.T) {
	const body = `{"type":"mysql","alert_channel":"webhook",` +
		`"webhook_url":"https://example.com/h"}`
	for _, listening := range []bool{false, true} {
		t.Run(strconv.FormatBool(listening), func(t *testing.T) {
			repo := newFakeRepo()
			svc := token.NewService(
				repo,
				token.MapRegistry{token.TypeMySQL: &triggerGen{}},
				token.ServiceConfig{},
			)
			h := token.NewHandler(
				svc, nil, nil, nil, nil, quietHandlerLogger(), listening,
			)

			w := postToken(t, h, body)

			if listening {
				require.Equal(t, http.StatusCreated, w.Code)
				return
			}
			require.Equal(t, http.StatusBadRequest, w.Code)
			require.Contains(t, w.Body.String(), "MYSQL_FAKE_ENABLED")
			require.Empty(t, repo.inserted)
		})
	}
}

func TestTokenViews_MySQLHasNoTriggerURL(t *testing.T) {
	const url = "https://canary.example.com/c/abc"
	mysqlToken := &token.Token{ID: "abc", Type: token.TypeMySQL}
	require.Empty(t, mysqlToken.ToResponse(url, "").TriggerURL)
	require.Empty(t, mysqlToken.ToManageView(url).TriggerURL)

	webbug := &token.Token{ID: "abc", Type: token.TypeWebbug}
	require.Equal(t, url, webbug.ToResponse(url, "").TriggerURL)
	require.Equal(t, url, webbug.ToManageView(url).TriggerURL)
}

func TestTokenViews_SendTimesInUTC(t *testing.T) {
	easternTime := time.FixedZone("EST", -5*60*60)
	at := time.Date(2026, time.December, 22, 20, 35, 24, 0, easternTime)
	tok := &token.Token{CreatedAt: at, LastTriggered: &at}
	for name, view := range map[string]any{
		"create response": tok.ToResponse("", ""),
		"manage page":     tok.ToManageView(""),
	} {
		t.Run(name, func(t *testing.T) {
			body, err := json.Marshal(view)
			require.NoError(t, err)
			require.Contains(
				t, string(body), `"created_at":"2026-12-23T01:35:24Z"`,
			)
			require.Contains(
				t, string(body), `"last_triggered":"2026-12-23T01:35:24Z"`,
			)
		})
	}
	require.Nil(t, (&token.Token{}).ToManageView("").LastTriggered)
}

func TestHandleTrigger_KnownTokenReturnsResponseAndRecordsEvent(t *testing.T) {
	gen := &triggerGen{
		tokenType: token.TypeWebbug,
		artifact:  generators.Artifact{Kind: generators.KindURL},
		resp: &generators.TriggerResponse{
			StatusCode:  200,
			ContentType: "image/gif",
			Body:        []byte{0x47, 0x49, 0x46, 0x38},
		},
		evt: &event.Event{SourceIP: "1.2.3.4"},
	}
	h, repo, rec := newWebbugHandler(t, gen)

	tok := &token.Token{
		ID: "abcdef012345", ManageID: "m", Type: token.TypeWebbug,
		AlertChannel: token.ChannelWebhook, Enabled: true,
		Metadata: json.RawMessage(`{}`),
	}
	require.NoError(t, repo.Insert(context.Background(), tok))

	r := chi.NewRouter()
	h.RegisterTriggerRoutes(r)

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/c/abcdef012345", nil)
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, "image/gif", w.Header().Get("Content-Type"))
	require.Equal(t, []byte{0x47, 0x49, 0x46, 0x38}, w.Body.Bytes())
	require.Len(t, rec.events, 1)
}

func TestHandleTrigger_TrimsTrailingUnderscoresFromPaddedID(t *testing.T) {
	gen := &triggerGen{
		tokenType: token.TypeWebbug,
		artifact:  generators.Artifact{Kind: generators.KindURL},
		resp: &generators.TriggerResponse{
			StatusCode:  200,
			ContentType: "image/gif",
			Body:        []byte{0x47},
		},
		evt: &event.Event{SourceIP: "1.2.3.4"},
	}
	h, repo, rec := newWebbugHandler(t, gen)

	tok := &token.Token{
		ID: "abcdef012345", ManageID: "m", Type: token.TypeWebbug,
		AlertChannel: token.ChannelWebhook, Enabled: true,
		Metadata: json.RawMessage(`{}`),
	}
	require.NoError(t, repo.Insert(context.Background(), tok))

	r := chi.NewRouter()
	h.RegisterTriggerRoutes(r)

	w := httptest.NewRecorder()
	padded := "/c/abcdef012345____________________"
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, padded, nil))

	require.Equal(t, http.StatusOK, w.Code)
	require.Len(t, rec.events, 1,
		"trailing-underscore padded id must still resolve to the real token "+
			"so PDFs already in the field (carrying padded URLs) record events")
}

func requirePixel(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, pixel.ContentType, w.Header().Get("Content-Type"))
	require.Equal(t, pixel.Clone(), w.Body.Bytes())
	require.Contains(t, w.Header().Get("Cache-Control"), "no-store")
}

func TestHandleTrigger_UnknownTokenGetsThePixel(t *testing.T) {
	h, _, rec := newWebbugHandler(t, &triggerGen{
		tokenType: token.TypeWebbug,
		resp:      &generators.TriggerResponse{StatusCode: http.StatusTeapot},
	})
	r := chi.NewRouter()
	h.RegisterTriggerRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/nonexistent1", nil))

	requirePixel(t, w)
	require.Empty(t, rec.events)
}

func TestHandleTrigger_GeneratorErrorLooksLikeAnUnknownToken(t *testing.T) {
	h, repo, rec := newWebbugHandler(t, &triggerGen{
		tokenType:  token.TypeWebbug,
		triggerErr: errors.New("cannot be triggered over HTTP"),
	})
	require.NoError(t, repo.Insert(context.Background(), &token.Token{
		ID: "abcdef012345", Type: token.TypeWebbug, Enabled: true,
	}))
	r := chi.NewRouter()
	h.RegisterTriggerRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/abcdef012345", nil))

	requirePixel(t, w)
	require.Empty(t, rec.events)
}

func afterHangUp(method, path, body string) *http.Request {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequestWithContext(
		ctx, method, path, strings.NewReader(body),
	)
	r.Header.Set("Content-Type", "application/json")
	return r
}

func TestTriggerRoutes_FinishAfterTheClientHangsUp(t *testing.T) {
	const id = "abcdef012345"
	repo := newFakeRepo()
	require.NoError(t, repo.Insert(context.Background(), &token.Token{
		ID: id, Type: token.TypeWebbug, Enabled: true,
	}))
	rec := &recordingEvents{}
	fingerprints := &capturedFingerprints{}
	svc := token.NewService(
		repo,
		token.MapRegistry{token.TypeWebbug: &triggerGen{
			resp: &generators.TriggerResponse{StatusCode: http.StatusOK},
			evt:  &event.Event{SourceIP: "1.2.3.4"},
		}},
		token.ServiceConfig{},
	)
	h := token.NewHandler(
		svc, rec, fingerprints, nil, nil, quietHandlerLogger(), false,
	)
	r := chi.NewRouter()
	h.RegisterTriggerRoutes(r)

	r.ServeHTTP(
		httptest.NewRecorder(),
		afterHangUp(http.MethodGet, "/c/"+id, ""),
	)
	require.Len(t, rec.events, 1)

	r.ServeHTTP(
		httptest.NewRecorder(),
		afterHangUp(
			http.MethodPost, "/c/"+id+"/fingerprint", `{"tz":"UTC"}`,
		),
	)
	require.Len(t, fingerprints.bodies, 1)
}

type hangingRepo struct{ *fakeRepo }

func (hangingRepo) GetByID(
	ctx context.Context,
	_ string,
) (*token.Token, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestHandleTrigger_GivesUpOnADatabaseThatHangs(t *testing.T) {
	const patience = 5 * time.Second
	synctest.Test(t, func(t *testing.T) {
		svc := token.NewService(
			hangingRepo{newFakeRepo()},
			token.MapRegistry{},
			token.ServiceConfig{},
		)
		h := token.NewHandler(
			svc, nil, nil, nil, nil, quietHandlerLogger(), false,
		)
		r := chi.NewRouter()
		h.RegisterTriggerRoutes(r)
		start := time.Now()

		w := httptest.NewRecorder()
		r.ServeHTTP(
			w, httptest.NewRequest(http.MethodGet, "/c/abcdef012345", nil),
		)

		requirePixel(t, w)
		require.Equal(t, patience, time.Since(start))
	})
}

func TestHandleTrigger_DisabledTokenIsRecordedAsMuted(t *testing.T) {
	gen := &triggerGen{
		tokenType: token.TypeWebbug,
		resp: &generators.TriggerResponse{
			StatusCode:  200,
			ContentType: "image/gif",
			Body:        []byte{0x47},
		},
		evt: &event.Event{SourceIP: "1.2.3.4"},
	}
	h, repo, rec := newWebbugHandler(t, gen)

	tok := &token.Token{
		ID: "disabled1234", ManageID: "m", Type: token.TypeWebbug,
		AlertChannel: token.ChannelWebhook, Enabled: false,
		Metadata: json.RawMessage(`{}`),
	}
	require.NoError(t, repo.Insert(context.Background(), tok))

	r := chi.NewRouter()
	h.RegisterTriggerRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/c/disabled1234", nil))

	require.Equal(t, http.StatusOK, w.Code)
	require.Len(t, rec.events, 1, "a disabled token keeps its history")
	require.True(t, rec.tokens[0].NotifyInfo().Muted)
}

func TestTriggerRoutes_AcceptEveryMethodAndSubPath(t *testing.T) {
	const id = "abcdef012345"
	cases := []struct{ method, path string }{
		{http.MethodGet, "/c/" + id},
		{http.MethodPost, "/c/" + id},
		{http.MethodHead, "/c/" + id},
		{http.MethodOptions, "/c/" + id},
		{http.MethodPut, "/c/" + id},
		{http.MethodPost, "/c/" + id + "/api/v1/series"},
		{http.MethodGet, "/c/" + id + "/fingerprint"},
		{http.MethodGet, "/k/" + id + "/api/v1/pods"},
	}
	for _, tc := range cases {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			h, repo, rec := newWebbugHandler(t, &triggerGen{
				tokenType: token.TypeWebbug,
				resp:      &generators.TriggerResponse{StatusCode: 200},
				evt:       &event.Event{SourceIP: "1.2.3.4"},
			})
			require.NoError(t, repo.Insert(context.Background(), &token.Token{
				ID: id, ManageID: "m", Type: token.TypeWebbug, Enabled: true,
			}))
			r := chi.NewRouter()
			h.RegisterTriggerRoutes(r)

			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))

			require.Equal(t, http.StatusOK, w.Code)
			require.Len(t, rec.events, 1)
		})
	}
}

type capturedFingerprints struct{ bodies []string }

func (c *capturedFingerprints) AttachFingerprint(
	ctx context.Context,
	_, _ string,
	fingerprint json.RawMessage,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.bodies = append(c.bodies, string(fingerprint))
	return nil
}

func postFingerprint(t *testing.T, contentType, body string) []string {
	t.Helper()
	captured := &capturedFingerprints{}
	svc := token.NewService(
		newFakeRepo(), token.MapRegistry{}, token.ServiceConfig{},
	)
	h := token.NewHandler(
		svc, nil, captured, nil, nil, quietHandlerLogger(), false,
	)
	r := chi.NewRouter()
	h.RegisterTriggerRoutes(r)

	req := httptest.NewRequest(
		http.MethodPost,
		"/c/abcdef012345/fingerprint",
		strings.NewReader(body),
	)
	req.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusNoContent, w.Code)
	return captured.bodies
}

func TestHandleFingerprint_TakesOnlyWhatIsDeclaredAsJSON(t *testing.T) {
	const body = `{"tz":"UTC"}`
	for contentType, want := range map[string][]string{
		"application/json":                {body},
		"Application/JSON; charset=utf-8": {body},
		"application/jsonp":               nil,
		"text/plain":                      nil,
		"":                                nil,
	} {
		t.Run(contentType, func(t *testing.T) {
			require.Equal(t, want, postFingerprint(t, contentType, body))
		})
	}
}

func TestHandleFingerprint_IgnoresBodiesNoBrowserSends(t *testing.T) {
	const (
		longestReferrer = 4096
		oversized       = 60_000
	)
	for name, tc := range map[string]struct {
		referrerLen int
		want        int
	}{
		"longest referrer a browser reports": {longestReferrer, 1},
		"tens of kilobytes":                  {oversized, 0},
	} {
		t.Run(name, func(t *testing.T) {
			got := postFingerprint(t, "application/json",
				`{"tz":"UTC","referrer":"`+
					strings.Repeat("r", tc.referrerLen)+`"}`)

			require.Len(t, got, tc.want)
		})
	}
}

func TestHandleFingerprint_ForwardsOnlyObjects(t *testing.T) {
	cases := []struct {
		body string
		want []string
	}{
		{`{"tz":"UTC"}`, []string{`{"tz":"UTC"}`}},
		{` {"tz":"UTC"} `, []string{`{"tz":"UTC"}`}},
		{`{}`, nil},
		{`[]`, nil},
		{`1`, nil},
		{`null`, nil},
		{`"x"`, nil},
		{`not json`, nil},
		{``, nil},
	}
	for _, tc := range cases {
		t.Run(tc.body, func(t *testing.T) {
			require.Equal(
				t, tc.want, postFingerprint(t, "application/json", tc.body),
			)
		})
	}
}

func TestHandleFingerprint_Returns204WithNoRecorder(t *testing.T) {
	gen := &triggerGen{tokenType: token.TypeWebbug}
	h, _, _ := newWebbugHandler(t, gen)

	r := chi.NewRouter()
	h.RegisterTriggerRoutes(r)

	req := httptest.NewRequest(http.MethodPost,
		"/c/anything/fingerprint", strings.NewReader(`{"x":1}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusNoContent, w.Code)
}

func TestArtifactToJSON_Kinds(t *testing.T) {
	cases := []struct {
		name string
		in   generators.Artifact
		want token.ArtifactJSON
	}{
		{
			"url",
			generators.Artifact{
				Kind:           generators.KindURL,
				URL:            "u",
				DestinationURL: "d",
			},
			token.ArtifactJSON{Kind: "url", URL: "u", DestinationURL: "d"},
		},
		{
			"file",
			generators.Artifact{
				Kind:        generators.KindFile,
				Filename:    "f.docx",
				ContentType: "x",
				Content:     []byte("hi"),
			},
			token.ArtifactJSON{
				Kind:        "file",
				Filename:    "f.docx",
				ContentType: "x",
				ContentB64:  "aGk=",
			},
		},
		{
			"text",
			generators.Artifact{
				Kind:        generators.KindText,
				Filename:    ".env",
				ContentType: "text/plain",
				Content:     []byte("KEY=v"),
			},
			token.ArtifactJSON{
				Kind:        "text",
				Filename:    ".env",
				ContentType: "text/plain",
				Content:     "KEY=v",
			},
		},
		{
			"conn",
			generators.Artifact{
				Kind:             generators.KindConnectionString,
				ConnectionString: "mysql://x",
			},
			token.ArtifactJSON{
				Kind:             "connection_string",
				ConnectionString: "mysql://x",
			},
		},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, exposeArtifactToJSON(c.in))
		})
	}
}

func exposeArtifactToJSON(a generators.Artifact) token.ArtifactJSON {
	gen := &triggerGen{tokenType: token.TypeWebbug, artifact: a}
	repo := newFakeRepo()
	svc := token.NewService(repo, token.MapRegistry{token.TypeWebbug: gen},
		token.ServiceConfig{BaseURL: "https://x"})
	h := token.NewHandler(svc, nil, nil, nil, nil, quietHandlerLogger(), false)

	r := chi.NewRouter()
	h.RegisterAPIRoutes(r)

	body := strings.NewReader(
		`{"type":"webbug","alert_channel":"webhook","webhook_url":"https://x/h","cf_turnstile_response":"t","metadata":{}}`,
	)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/tokens", body))

	var resp struct {
		Data struct {
			Artifact token.ArtifactJSON `json:"artifact"`
		} `json:"data"`
	}
	if jsonErr := json.NewDecoder(w.Body).Decode(&resp); jsonErr != nil {
		panic(jsonErr)
	}
	return resp.Data.Artifact
}

type fakeEventQuery struct {
	listResult event.ListResult
	listErr    error
	countN     int64
	countErr   error
	lastTokID  string
	lastOpts   event.ListOptions
}

func (f *fakeEventQuery) ListByToken(
	_ context.Context,
	tokenID string,
	opts event.ListOptions,
) (event.ListResult, error) {
	f.lastTokID = tokenID
	f.lastOpts = opts
	return f.listResult, f.listErr
}

func (f *fakeEventQuery) CountByToken(
	_ context.Context,
	_ string,
) (int64, error) {
	return f.countN, f.countErr
}

type fakeDedupCounter struct {
	n   int64
	err error
}

func (f *fakeDedupCounter) CountActiveDedup(
	_ context.Context,
	_ string,
) (int64, error) {
	return f.n, f.err
}

func newManageHandler(
	t *testing.T,
	eq *fakeEventQuery,
	dc *fakeDedupCounter,
) (*token.Handler, *fakeRepo) {
	t.Helper()
	repo := newFakeRepo()
	svc := token.NewService(repo, token.MapRegistry{},
		token.ServiceConfig{
			BaseURL:   "https://canary.example.com",
			ManageURL: "https://canary.example.com",
		})
	return token.NewHandler(
			svc,
			nil,
			nil,
			eq,
			dc,
			quietHandlerLogger(),
			false,
		),
		repo
}

func seedToken(t *testing.T, repo *fakeRepo, manageID string) *token.Token {
	t.Helper()
	tok := &token.Token{
		ID:           "tok" + manageID[:8],
		ManageID:     manageID,
		Type:         token.TypeWebbug,
		Memo:         "manage-test",
		AlertChannel: token.ChannelWebhook,
		WebhookURL:   strPtr("https://x/h"),
		CreatedIP:    "1.1.1.1",
		CreatedFP:    "fp",
		Metadata:     json.RawMessage(`{}`),
		Enabled:      true,
		TriggerCount: 5,
	}
	require.NoError(t, repo.Insert(context.Background(), tok))
	return tok
}

func strPtr(s string) *string { return &s }

func decodeManage(t *testing.T, body []byte) struct {
	Success bool                 `json:"success"`
	Data    token.ManageResponse `json:"data"`
} {
	t.Helper()
	var resp struct {
		Success bool                 `json:"success"`
		Data    token.ManageResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &resp))
	return resp
}

func TestGetManage_HappyPath(t *testing.T) {
	t.Parallel()
	eq := &fakeEventQuery{
		countN: 17,
		listResult: event.ListResult{
			Events: []event.Event{
				{ID: 42, TokenID: "x", SourceIP: "1.2.3.4"},
				{ID: 41, TokenID: "x", SourceIP: "5.6.7.8"},
			},
			HasMore: false,
		},
	}
	dc := &fakeDedupCounter{n: 3}
	h, repo := newManageHandler(t, eq, dc)
	tok := seedToken(t, repo, "11111111-1111-1111-1111-111111111111")

	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	req := httptest.NewRequest(http.MethodGet, "/m/"+tok.ManageID, nil)
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, "body=%s", w.Body.String())
	resp := decodeManage(t, w.Body.Bytes())
	require.True(t, resp.Success)
	require.Equal(t, tok.ID, resp.Data.Token.ID)
	require.Equal(
		t,
		"https://canary.example.com/c/"+tok.ID,
		resp.Data.Token.TriggerURL,
	)
	require.Equal(t, int64(5), resp.Data.Token.TriggerCount)
	require.Len(t, resp.Data.Events, 2)
	require.Equal(t, int64(17), resp.Data.EventsTotal)
	require.Equal(t, int64(3), resp.Data.EventsSilencedActive)
}

func TestGetManage_404OnUnknownManageID(t *testing.T) {
	t.Parallel()
	h, _ := newManageHandler(t, &fakeEventQuery{}, &fakeDedupCounter{})

	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(
		w,
		httptest.NewRequest(http.MethodGet, "/m/does-not-exist", nil),
	)
	require.Equal(t, http.StatusNotFound, w.Code)
	require.Contains(t, w.Body.String(), "NOT_FOUND")
}

func TestManageRoutes_AcceptOnlyWhatTheColumnStores(t *testing.T) {
	t.Parallel()
	const stored = "88888888-8888-8888-8888-888888888888"
	cases := []struct {
		id   string
		want int
	}{
		{"88888888-8888-8888", http.StatusNotFound},
		{"urn:uuid:99999999-9999-9999-9999-999999999999", http.StatusNotFound},
		{"urn:uuid:" + stored, http.StatusOK},
		{stored, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			t.Parallel()
			h, repo := newManageHandler(
				t, &fakeEventQuery{}, &fakeDedupCounter{},
			)
			seedToken(t, repo, stored)
			r := chi.NewRouter()
			h.RegisterManageRoutes(r)

			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(
				http.MethodGet, "/m/"+tc.id, nil,
			))

			require.Equal(t, tc.want, w.Code, "body=%s", w.Body.String())
		})
	}
}

func TestManageRoutes_TheLinkInAnAlertCannotDelete(t *testing.T) {
	t.Parallel()
	h, repo := newManageHandler(t, &fakeEventQuery{}, &fakeDedupCounter{})
	tok := seedToken(t, repo, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
	inAlert := tok.NotifyInfo().ViewID
	r := chi.NewRouter()
	h.RegisterManageRoutes(r)
	send := func(method, linkID string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(method, "/m/"+linkID, nil))
		return w
	}

	for _, link := range []struct {
		id        string
		canDelete bool
	}{
		{tok.ManageID, true},
		{inAlert, false},
	} {
		w := send(http.MethodGet, link.id)
		require.Equal(t, http.StatusOK, w.Code)
		require.Equal(
			t,
			link.canDelete,
			decodeManage(t, w.Body.Bytes()).Data.Token.CanDelete,
		)
	}
	require.Equal(
		t, http.StatusNotFound, send(http.MethodDelete, inAlert).Code,
	)
	require.Equal(
		t, http.StatusNoContent, send(http.MethodDelete, tok.ManageID).Code,
	)
}

func TestGetManage_500WhenTheEventLogIsUnreadable(t *testing.T) {
	t.Parallel()
	queryErr := errors.New("connection reset")
	cases := map[string]*fakeEventQuery{
		"listing fails":  {listErr: queryErr, countN: 3},
		"counting fails": {countErr: queryErr},
	}
	for name, eq := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, repo := newManageHandler(t, eq, &fakeDedupCounter{})
			tok := seedToken(t, repo, "99999999-9999-9999-9999-999999999999")
			r := chi.NewRouter()
			h.RegisterManageRoutes(r)

			w := httptest.NewRecorder()
			r.ServeHTTP(w, httptest.NewRequest(
				http.MethodGet, "/m/"+tok.ManageID, nil,
			))

			require.Equal(t, http.StatusInternalServerError, w.Code)
			require.Contains(t, w.Body.String(), "INTERNAL_ERROR")
		})
	}
}

func TestGetManage_SilencedCountIsBestEffort(t *testing.T) {
	t.Parallel()
	h, repo := newManageHandler(
		t,
		&fakeEventQuery{countN: 2},
		&fakeDedupCounter{err: errors.New("redis down")},
	)
	tok := seedToken(t, repo, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(
		http.MethodGet, "/m/"+tok.ManageID, nil,
	))

	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(
		t, int64(2), decodeManage(t, w.Body.Bytes()).Data.EventsTotal,
	)
}

func TestGetManage_400OnBadCursor(t *testing.T) {
	t.Parallel()
	h, repo := newManageHandler(t, &fakeEventQuery{}, &fakeDedupCounter{})
	tok := seedToken(t, repo, "22222222-2222-2222-2222-222222222222")

	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/m/"+tok.ManageID+"?cursor=notanumber", nil))
	require.Equal(t, http.StatusBadRequest, w.Code)
	require.Contains(t, w.Body.String(), "BAD_CURSOR")
}

func TestGetManage_400OnNegativeCursor(t *testing.T) {
	t.Parallel()
	h, repo := newManageHandler(t, &fakeEventQuery{}, &fakeDedupCounter{})
	tok := seedToken(t, repo, "33333333-3333-3333-3333-333333333333")

	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/m/"+tok.ManageID+"?cursor=-1", nil))
	require.Equal(t, http.StatusBadRequest, w.Code)
}

func TestGetManage_PaginationCursorAndHasMore(t *testing.T) {
	t.Parallel()
	full := []event.Event{}
	for i := 20; i > 0; i-- {
		full = append(full, event.Event{ID: int64(i), SourceIP: "1.1.1.1"})
	}
	eq := &fakeEventQuery{
		listResult: event.ListResult{
			Events:     full,
			HasMore:    true,
			NextCursor: 1,
		},
		countN: 50,
	}
	h, repo := newManageHandler(t, eq, &fakeDedupCounter{})
	tok := seedToken(t, repo, "44444444-4444-4444-4444-444444444444")

	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/m/"+tok.ManageID, nil))
	require.Equal(t, http.StatusOK, w.Code)

	resp := decodeManage(t, w.Body.Bytes())
	require.Len(t, resp.Data.Events, 20)
	require.True(t, resp.Data.Page.HasMore)
	require.Equal(t, "1", resp.Data.Page.NextCursor,
		"cursor is the ID of the last event returned")
}

func TestGetManage_LimitParamRespected(t *testing.T) {
	t.Parallel()
	eq := &fakeEventQuery{}
	h, repo := newManageHandler(t, eq, &fakeDedupCounter{})
	tok := seedToken(t, repo, "55555555-5555-5555-5555-555555555555")

	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/m/"+tok.ManageID+"?limit=5", nil))
	require.Equal(t, http.StatusOK, w.Code)
	require.Equal(t, 5, eq.lastOpts.Limit)
}

func TestGetManage_LimitCappedAtMax(t *testing.T) {
	t.Parallel()
	eq := &fakeEventQuery{}
	h, repo := newManageHandler(t, eq, &fakeDedupCounter{})
	tok := seedToken(t, repo, "66666666-6666-6666-6666-666666666666")

	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet,
		"/m/"+tok.ManageID+"?limit=999", nil))
	require.Equal(t, http.StatusOK, w.Code)
	require.LessOrEqual(t, eq.lastOpts.Limit, 100,
		"limit should be capped at manageMaxPageSize")
}

func TestDeleteManage_HappyPath(t *testing.T) {
	t.Parallel()
	h, repo := newManageHandler(t, &fakeEventQuery{}, &fakeDedupCounter{})
	tok := seedToken(t, repo, "77777777-7777-7777-7777-777777777777")

	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(
		w,
		httptest.NewRequest(http.MethodDelete, "/m/"+tok.ManageID, nil),
	)
	require.Equal(t, http.StatusNoContent, w.Code)
}

func TestDeleteManage_404OnUnknownManageID(t *testing.T) {
	t.Parallel()
	h, _ := newManageHandler(t, &fakeEventQuery{}, &fakeDedupCounter{})

	r := chi.NewRouter()
	h.RegisterManageRoutes(r)

	w := httptest.NewRecorder()
	r.ServeHTTP(
		w,
		httptest.NewRequest(http.MethodDelete, "/m/does-not-exist", nil),
	)
	require.Equal(t, http.StatusNotFound, w.Code)
}
