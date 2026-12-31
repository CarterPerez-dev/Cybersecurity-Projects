/*
©AngelaMos | 2026
handlers_test.go

Tests for the status codes of the API and for the credits of the locations

The requests go straight to the router, without a network. Each stub embeds
store.Store and has only the methods that its requests need. For a missing row
it returns pgx.ErrNoRows like the real store, and handlers.go has to find the
sql.ErrNoRows that this error wraps.

Tests:
  A missing session, attacker or recording is 404, and an ID like NaN is 400
  Any other failure is 500, and only then the log says why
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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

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
