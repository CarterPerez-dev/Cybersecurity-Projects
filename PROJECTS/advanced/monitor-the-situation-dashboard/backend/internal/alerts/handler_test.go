/*
©AngelaMos | 2026
handler_test.go

Tests for the API of the alert rules and for the default rules

The requests go through the real routes to a Postgres in a container. Only the
authenticator is a fake, which signs everybody in as the same user.

Tests:
  A default rule that was removed or renamed is not offered again
  The missing defaults come back on request, each of them once
  An unknown topic is refused, and so is a predicate that does not compile
  An account can have 25 rules and no more
  The history lists the alerts that fired, the newest first
  Every default rule fires on the event that its name describes

Connects to:
  handler.go, repository.go, entity.go - the code under test
  engine_test.go - has the fakes that the test of the defaults uses
  testdb.go - starts Postgres
*/

package alerts_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/collectors/cve"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/events"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/middleware"
	"github.com/carterperez-dev/monitor-the-situation/backend/internal/testdb"
)

const (
	rulesPath    = "/me/alerts"
	defaultsPath = rulesPath + "/defaults"
	historyPath  = rulesPath + "/history"
	maxRules     = 25
)

func addUser(t *testing.T, db *sqlx.DB) string {
	t.Helper()
	var userID string
	require.NoError(t, db.Get(&userID, `
		INSERT INTO users (email, password_hash)
		VALUES ('user@example.com', 'x') RETURNING id`))
	return userID
}

func newAPI(t *testing.T, db *sqlx.DB, userID string) http.Handler {
	t.Helper()
	r := chi.NewRouter()
	alerts.NewHandler(alerts.NewRepository(db)).RegisterRoutes(
		r,
		func(next http.Handler) http.Handler {
			return http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					next.ServeHTTP(w, r.WithContext(context.WithValue(
						r.Context(), middleware.UserIDKey, userID)))
				},
			)
		},
	)
	return r
}

func send(
	t *testing.T,
	api http.Handler,
	method, path string,
	body map[string]any,
) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	w := httptest.NewRecorder()
	api.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(raw)))
	return w
}

func ruleNames(t *testing.T, repo alerts.Repository, userID string) []string {
	t.Helper()
	rules, err := repo.ListByUser(t.Context(), userID)
	require.NoError(t, err)
	names := make([]string, 0, len(rules))
	for _, r := range rules {
		names = append(names, r.Name)
	}
	return names
}

func defaultNames() []string {
	names := []string{}
	for _, def := range alerts.Defaults() {
		names = append(names, def.Name)
	}
	return names
}

func TestRepository_OffersEachDefaultRuleOnce(t *testing.T) {
	db := testdb.New(t)
	userID := addUser(t, db)
	repo := alerts.NewRepository(db)
	require.NoError(t, repo.SeedDefaults(t.Context(), userID))
	require.ElementsMatch(t, defaultNames(), ruleNames(t, repo, userID))

	rules, err := repo.ListByUser(t.Context(), userID)
	require.NoError(t, err)
	require.NoError(t, repo.Delete(t.Context(), rules[0].ID, userID))
	rules[1].Name = "a name of my own"
	require.NoError(t, repo.Update(t.Context(), &rules[1]))
	kept := ruleNames(t, repo, userID)

	require.NoError(t, repo.SeedDefaults(t.Context(), userID))
	require.Equal(t, kept, ruleNames(t, repo, userID))
}

func TestHandler_RestoresTheDefaultRulesOnRequest(t *testing.T) {
	db := testdb.New(t)
	userID := addUser(t, db)
	api := newAPI(t, db, userID)
	repo := alerts.NewRepository(db)
	require.NoError(t, repo.SeedDefaults(t.Context(), userID))
	rules, err := repo.ListByUser(t.Context(), userID)
	require.NoError(t, err)
	for _, r := range rules[:2] {
		require.NoError(t, repo.Delete(t.Context(), r.ID, userID))
	}

	for range 2 {
		w := send(t, api, http.MethodPost, defaultsPath, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.ElementsMatch(t, defaultNames(), ruleNames(t, repo, userID))
	}
	restored, err := repo.ListByUser(t.Context(), userID)
	require.NoError(t, err)
	for _, r := range restored {
		require.True(t, r.Enabled, r.Name)
	}
}

func TestHandler_RejectsRulesThatCannotWork(t *testing.T) {
	db := testdb.New(t)
	api := newAPI(t, db, addUser(t, db))

	valid := map[string]any{
		"name": "big quakes", "topic": "earthquake",
		"predicate": "event.properties.mag >= 6.5", "enabled": true,
	}
	created := send(t, api, http.MethodPost, rulesPath, valid)
	require.Equal(t, http.StatusCreated, created.Code, created.Body.String())
	var stored struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(created.Body.Bytes(), &stored))

	unknownTopic := map[string]any{
		"name": "x", "topic": "no_such_topic", "enabled": true,
	}
	require.Equal(t, http.StatusBadRequest,
		send(t, api, http.MethodPost, rulesPath, unknownTopic).Code)

	for name, predicate := range map[string]string{
		"not an expression":  "event.CVSS >>> (",
		"not a condition":    "1 + 1",
		"regular expression": "event.headline.matches('a+')",
		"nested loops":       nestedLoops(3),
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, http.StatusBadRequest,
				send(t, api, http.MethodPost, rulesPath, map[string]any{
					"name": "x", "topic": "cve_new", "predicate": predicate,
				}).Code)
			require.Equal(t, http.StatusBadRequest,
				send(t, api, http.MethodPatch,
					rulesPath+"/"+stored.Data.ID,
					map[string]any{"predicate": predicate}).Code)
		})
	}
}

func TestHandler_LimitsTheNumberOfRulesPerUser(t *testing.T) {
	db := testdb.New(t)
	userID := addUser(t, db)
	api := newAPI(t, db, userID)

	for i := range maxRules {
		w := send(t, api, http.MethodPost, rulesPath, map[string]any{
			"name": fmt.Sprintf("rule %d", i), "topic": "kev_added",
		})
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	}
	for path, body := range map[string]map[string]any{
		rulesPath:    {"name": "one too many", "topic": "kev_added"},
		defaultsPath: nil,
	} {
		w := send(t, api, http.MethodPost, path, body)
		require.Equal(t, http.StatusConflict, w.Code, path)
		require.Contains(t, w.Body.String(), "RULE_LIMIT_REACHED")
	}
	require.Len(t,
		ruleNames(t, alerts.NewRepository(db), userID), maxRules)
}

func TestHandler_ListsTheAlertsThatFired(t *testing.T) {
	db := testdb.New(t)
	userID := addUser(t, db)
	api := newAPI(t, db, userID)
	history := func() string {
		w := send(t, api, http.MethodGet, historyPath, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		return w.Body.String()
	}
	require.JSONEq(t, `{"success":true,"data":[]}`, history())

	repo := alerts.NewRepository(db)
	fired := rule(userID, events.TopicKEVAdded, "")
	fired.ID = ""
	require.NoError(t, repo.Create(t.Context(), &fired))
	firedAt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for i, row := range []alerts.HistoryRow{
		{
			DeliveredTo:    []string{"mine"},
			DeliveryErrors: json.RawMessage(`{"other":"no answer"}`),
		},
		{DeliveredTo: []string{}},
	} {
		row.RuleID, row.UserID = fired.ID, userID
		row.FiredAt = firedAt.Add(time.Duration(-i) * time.Hour)
		row.Payload = json.RawMessage(`{"cveID":"CVE-2026-0001"}`)
		require.NoError(t, repo.RecordFire(t.Context(), row))
	}

	var listed struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal([]byte(history()), &listed))
	require.Len(t, listed.Data, 2)
	at, err := time.Parse(
		time.RFC3339, fmt.Sprint(listed.Data[0]["fired_at"]))
	require.NoError(t, err)
	require.True(t, firedAt.Equal(at), at)
	for _, row := range listed.Data {
		require.NotZero(t, row["id"])
		delete(row, "id")
		delete(row, "fired_at")
	}
	require.Equal(t, []map[string]any{
		{
			"rule_id":         fired.ID,
			"payload":         map[string]any{"cveID": "CVE-2026-0001"},
			"delivered_to":    []any{"mine"},
			"delivery_errors": map[string]any{"other": "no answer"},
		},
		{
			"rule_id":         fired.ID,
			"payload":         map[string]any{"cveID": "CVE-2026-0001"},
			"delivered_to":    []any{},
			"delivery_errors": map[string]any{},
		},
	}, listed.Data)
}

func TestDefaults_FireOnTheEventsTheyDescribe(t *testing.T) {
	samples := map[string]map[string]any{
		"KEV: every newly-added entry": {"cveID": "CVE-2026-0001"},
		"CVE: critical (CVSS≥9 or EPSS≥0.95)": {
			"CVSS": 5.0, "EPSSPercentile": cve.AlertPercentile,
		},
		"Earthquake: M6.5+": {
			"properties": map[string]any{"mag": 7.1},
		},
		"Space weather: Kp≥7 or X-class flare": {"xray_class": "X1.2"},
		"Ransomware: every new victim":         {"post_title": "Acme"},
		"BGP hijack: confidence≥9":             {"confidenceScore": 10.0},
		"BTC: 1h drop ≥5%": {
			"symbol": "BTC-USD", "change_pct_1h": -6.0,
		},
		"ETH: 1h drop ≥5%": {
			"symbol": "ETH-USD", "change_pct_1h": -6.0,
		},
	}
	require.Len(t, alerts.Defaults(), len(samples))

	for _, def := range alerts.Defaults() {
		t.Run(def.Name, func(t *testing.T) {
			notifier := &inbox{}
			engine, _ := startEngine(t, alerts.EngineConfig{
				Repo: &ruleStore{rules: []alerts.Rule{
					rule(victim, events.Topic(def.Topic), def.Predicate),
				}},
				Notifier: notifier,
				Loader:   notifier,
			})
			require.Contains(t, samples, def.Name)
			engine.Evaluate(context.Background(), events.Event{
				Topic:   events.Topic(def.Topic),
				Payload: samples[def.Name],
			})
			engine.Wait()
			require.Equal(t, 1, notifier.Received(victim))
		})
	}
}
