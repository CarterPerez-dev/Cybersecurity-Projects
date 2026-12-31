/*
©AngelaMos | 2026
handlers_test.go

Tests for the status codes of the API, its time limits and the credits it owes

The requests go straight to the router, without a network. Each stub embeds
store.Store and has only the methods that its requests need. For a missing row
it returns pgx.ErrNoRows like the real store, and handlers.go has to find the
sql.ErrNoRows that this error wraps.

Tests:
  A missing session, attacker or recording is 404, and an ID like NaN is 400
  Any other failure is 500, and only then the log says why
  A database that is away is a 503, with one line a minute in the log
  Every answer but the live view has a limit, and every question to the database
  The health answer says whether the database answers, and stays a 200
  Every source of the stored locations is credited with its text and link

Connects to:
  handlers.go - the code under test
  router.go - New() builds the server around a stub
  repository.go - has the Store interface
*/

package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/CarterPerez-dev/hive/internal/config"
	"github.com/CarterPerez-dev/hive/internal/event"
	"github.com/CarterPerez-dev/hive/internal/mitre"
	"github.com/CarterPerez-dev/hive/internal/session"
	"github.com/CarterPerez-dev/hive/internal/store"
	"github.com/CarterPerez-dev/hive/pkg/types"
)

type failingStore struct {
	store.Store
	err error
}

func (s *failingStore) GetSession(
	context.Context, string,
) (*types.Session, error) {
	return nil, s.err
}

func (s *failingStore) GetAttacker(
	context.Context, int64,
) (*types.Attacker, error) {
	return nil, s.err
}

func (s *failingStore) GeoSources(
	context.Context,
) ([]string, error) {
	return nil, s.err
}

func TestOnlyMissingRecordsAreReportedAsNotFound(t *testing.T) {
	cfg := config.Default()
	cfg.Log.ReplayDir = t.TempDir()
	require.NoError(t, os.Mkdir(
		filepath.Join(cfg.Log.ReplayDir, "unreadable.cast"), 0o755,
	))
	db := &failingStore{}
	var log bytes.Buffer
	logger := zerolog.New(&log).Level(zerolog.ErrorLevel)
	router := New(
		db, event.NewBus(), mitre.NewIndex(),
		session.NewTracker(), cfg, &logger,
	).router

	outage := errors.New("connection refused")
	for _, tt := range []struct {
		path   string
		err    error
		status int
		logged string
	}{
		{"/api/sessions/abc", pgx.ErrNoRows, http.StatusNotFound, ""},
		{
			"/api/sessions/abc", outage,
			http.StatusInternalServerError, "connection refused",
		},
		{"/api/attackers/7", pgx.ErrNoRows, http.StatusNotFound, ""},
		{
			"/api/attackers/7", outage,
			http.StatusInternalServerError, "connection refused",
		},
		{"/api/attackers/NaN", nil, http.StatusBadRequest, ""},
		{
			"/api/geo/credits", outage,
			http.StatusInternalServerError, "connection refused",
		},
		{"/api/sessions/unrecorded/replay", nil, http.StatusNotFound, ""},
		{
			"/api/sessions/unreadable/replay", nil,
			http.StatusInternalServerError, "is a directory",
		},
	} {
		db.err = tt.err
		log.Reset()
		answer := httptest.NewRecorder()
		router.ServeHTTP(answer, httptest.NewRequest(
			http.MethodGet, tt.path, nil,
		))
		assert.Equal(t, tt.status, answer.Code, "%s: %v", tt.path, tt.err)
		if tt.logged == "" {
			assert.Empty(t, log.String(), tt.path)
		} else {
			assert.Contains(t, log.String(), tt.logged, tt.path)
		}
	}
}

func apiOver(db store.Store) http.Handler {
	logger := zerolog.Nop()
	return New(
		db, event.NewBus(), mitre.NewIndex(),
		session.NewTracker(), config.Default(), &logger,
	).router
}

func get(api http.Handler, path string) *httptest.ResponseRecorder {
	answer := httptest.NewRecorder()
	api.ServeHTTP(answer, httptest.NewRequest(http.MethodGet, path, nil))
	return answer
}

func TestAnOutageOfTheDatabaseIsNamedAsOne(t *testing.T) {
	db := &failingStore{}
	api := apiOver(db)

	for name, tt := range map[string]struct {
		err    error
		status int
		says   string
	}{
		"it hangs": {
			fmt.Errorf("counting: %w", context.DeadlineExceeded),
			http.StatusServiceUnavailable, databaseIsAway,
		},
		"a query is wrong": {
			errors.New("no such column"),
			http.StatusInternalServerError, "failed to read session",
		},
	} {
		t.Run(name, func(t *testing.T) {
			db.err = tt.err
			answer := get(api, "/api/sessions/abc")
			assert.Equal(t, tt.status, answer.Code)
			assert.JSONEq(
				t, `{"error": "`+tt.says+`"}`, answer.Body.String(),
			)
		})
	}
}

func TestAnOutageIsOneLineAMinuteInTheLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var log bytes.Buffer
		logger := zerolog.New(&log)
		api := New(
			&failingStore{err: context.DeadlineExceeded}, event.NewBus(),
			mitre.NewIndex(), session.NewTracker(), config.Default(), &logger,
		).router

		for want := range 3 {
			for range 5 {
				get(api, "/api/sessions/abc")
			}
			assert.Equal(t, want+1, strings.Count(
				log.String(), databaseIsAway,
			))
			time.Sleep(config.DefaultAPIOutageLog)
		}
	})
}

type patientStore struct {
	store.Store
	left time.Duration
}

func (s *patientStore) GeoSources(ctx context.Context) ([]string, error) {
	deadline, _ := ctx.Deadline()
	s.left = time.Until(deadline)
	return nil, nil
}

func (s *patientStore) Ping(ctx context.Context) error {
	_, err := s.GeoSources(ctx)
	return err
}

func TestEveryQuestionToTheDatabaseHasALimit(t *testing.T) {
	db := &patientStore{}
	api := apiOver(db)

	for path, limit := range map[string]time.Duration{
		"/api/geo/credits": config.DefaultAPIAnswerLimit,
		"/api/health":      config.DefaultAPIHealthLimit,
	} {
		assert.Equal(t, http.StatusOK, get(api, path).Code)
		assert.Positive(t, db.left, path)
		assert.LessOrEqual(t, db.left, limit, path)
	}
}

func TestEveryAnswerButTheLiveViewHasALimit(t *testing.T) {
	router, ok := apiOver(nil).(chi.Routes)
	require.True(t, ok)

	routes := 0
	require.NoError(t, chi.Walk(router, func(
		_, route string, _ http.Handler,
		middlewares ...func(http.Handler) http.Handler,
	) error {
		var hasLimit bool
		chi.Chain(middlewares...).HandlerFunc(
			func(_ http.ResponseWriter, r *http.Request) {
				_, hasLimit = r.Context().Deadline()
			},
		).ServeHTTP(
			httptest.NewRecorder(),
			httptest.NewRequest(http.MethodGet, "http://localhost", nil),
		)
		assert.Equal(t, route != "/ws/events", hasLimit, route)
		routes++
		return nil
	}))
	assert.Greater(t, routes, 1)
}

type absentStore struct {
	store.Store
	err error
}

func (s *absentStore) Ping(context.Context) error {
	return s.err
}

func TestTheHealthAnswerSaysWhetherTheDatabaseAnswers(t *testing.T) {
	for says, err := range map[string]error{
		healthy: nil, unreachable: context.DeadlineExceeded,
	} {
		answer := get(apiOver(&absentStore{err: err}), "/api/health")
		assert.Equal(t, http.StatusOK, answer.Code)
		assert.Contains(t, answer.Body.String(), `"database":"`+says+`"`)
		assert.Contains(t, answer.Body.String(), `"status":"ok"`)
	}
}

type locatedStore struct {
	store.Store
	sources []string
}

func (s *locatedStore) GeoSources(
	context.Context,
) ([]string, error) {
	return s.sources, nil
}

func TestEverySourceOfTheLocationsIsCredited(t *testing.T) {
	db := &locatedStore{sources: []string{config.DBIP, config.MaxMind}}
	logger := zerolog.Nop()
	answer := httptest.NewRecorder()
	New(
		db, event.NewBus(), mitre.NewIndex(),
		session.NewTracker(), config.Default(), &logger,
	).router.ServeHTTP(answer, httptest.NewRequest(
		http.MethodGet, "/api/geo/credits", nil,
	))

	assert.Equal(t, http.StatusOK, answer.Code)
	assert.JSONEq(t, `{"data": [
		{
			"text": "IP Geolocation by DB-IP",
			"url": "https://db-ip.com"
		},
		{
			"text": "This product includes GeoLite Data created by MaxMind",
			"url": "https://www.maxmind.com"
		}
	]}`, answer.Body.String())
}
