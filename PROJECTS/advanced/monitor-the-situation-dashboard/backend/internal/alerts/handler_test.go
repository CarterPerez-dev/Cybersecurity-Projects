/*
©AngelaMos | 2026
handler_test.go

Tests for the API of the alert rules and for how the default rules are offered

The requests go through the real routes to a Postgres in a container. Only the
authenticator is a fake, which signs everybody in as the same user. In the same
database there is a neighbor who has all default rules, no room for another one
and an alert in the history. So a statement that forgets whose rules it is about
gives a wrong result.

Tests:
  A default rule is added once, whether a login offers it first or a request
    brings it back, also if both happen at the same moment
  One that was removed or renamed is not offered again
  The rules are listed by topic and name, whichever was added first
  None is added if they do not all fit, and a later login offers them again
  A new rule is stored as it is sent, and the engine gets those that are enabled
  A topic that nobody sends is refused, and so is a predicate that does not
    compile
  A field that breaks a rule is refused by its name, and so is a broken body
  A database that fails is a 500 on every route, without the reason
  An ID that is no UUID is answered with 404, and so is a rule of somebody else,
    which only its owner can remove
  A change writes only the fields that were sent, so two at once both count
  An account can have 25 rules and no more, also if two arrive at once
  The history lists the alerts that fired, the newest first, and 500 at most

Connects to:
  handler.go, repository.go, entity.go - the code under test
  engine_test.go - has rule() and nestedLoops()
  entity_test.go - checks what the default rules do
  testdb.go, locks.go - start Postgres and let it wait
*/

package alerts_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jmoiron/sqlx"
	"github.com/stretchr/testify/require"

	"github.com/carterperez-dev/monitor-the-situation/backend/internal/alerts"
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

func newDatabase(t *testing.T) *sqlx.DB {
	t.Helper()
	db := testdb.New(t)
	repo := alerts.NewRepository(db)
	neighbor := addUser(t, db)
	require.NoError(t, repo.SeedDefaults(t.Context(), neighbor))
	addRules(t, db, neighbor, maxRules-len(alerts.Defaults()))
	require.NoError(t, repo.RecordFire(t.Context(), alerts.HistoryRow{
		RuleID:      rulesOf(t, repo, neighbor)[0].ID,
		UserID:      neighbor,
		DeliveredTo: []string{"theirs"},
	}))
	return db
}

func addUser(t *testing.T, db *sqlx.DB) string {
	t.Helper()
	var userID string
	require.NoError(t, db.Get(&userID, `
		INSERT INTO users (email, password_hash)
		VALUES (gen_random_uuid() || '@example.com', 'x') RETURNING id`))
	return userID
}

func addRules(t *testing.T, db *sqlx.DB, userID string, count int) {
	t.Helper()
	_, err := db.Exec(`
		INSERT INTO alert_rules (user_id, name, topic, predicate, cooldown_sec)
		SELECT $1, 'rule ' || n, 'kev_added', 'event.cveID != ""', 300
		  FROM generate_series(1, $2::int) AS n`, userID, count)
	require.NoError(t, err)
}

func newAPIOn(repo alerts.Repository, userID string) http.Handler {
	r := chi.NewRouter()
	alerts.NewHandler(repo).RegisterRoutes(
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

func dataOf[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var body struct {
		Data T `json:"data"`
	}
	require.NoError(t,
		json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
	return body.Data
}

func rulesOf(
	t *testing.T,
	repo alerts.Repository,
	userID string,
) []alerts.Rule {
	t.Helper()
	rules, err := repo.ListByUser(t.Context(), userID)
	require.NoError(t, err)
	return rules
}

func requireDefaultRules(
	t *testing.T,
	repo alerts.Repository,
	userID string,
) {
	t.Helper()
	stored := []alerts.DefaultRuleSeed{}
	for _, r := range rulesOf(t, repo, userID) {
		require.True(t, r.Enabled, r.Name)
		stored = append(stored, alerts.DefaultRuleSeed{
			Name:        r.Name,
			Topic:       r.Topic,
			Predicate:   r.Predicate,
			CooldownSec: r.CooldownSec,
		})
	}
	byTopicAndName := alerts.Defaults()
	slices.SortFunc(byTopicAndName, func(a, b alerts.DefaultRuleSeed) int {
		return cmp.Or(
			strings.Compare(a.Topic, b.Topic), strings.Compare(a.Name, b.Name))
	})
	require.Equal(t, byTopicAndName, stored)
}

type addDefaults func(alerts.Repository, context.Context, string) error

func waysToAddDefaults() map[string]addDefaults {
	return map[string]addDefaults{
		"a login":   alerts.Repository.SeedDefaults,
		"a request": alerts.Repository.RestoreDefaults,
	}
}

func TestRepository_ADefaultRuleThatIsRemovedOrRenamedStaysAway(
	t *testing.T,
) {
	db := newDatabase(t)
	repo := alerts.NewRepository(db)
	for name, add := range waysToAddDefaults() {
		t.Run("added by "+name, func(t *testing.T) {
			userID := addUser(t, db)
			require.NoError(t, add(repo, t.Context(), userID))
			requireDefaultRules(t, repo, userID)

			rules := rulesOf(t, repo, userID)
			require.NoError(t, repo.Delete(t.Context(), rules[0].ID, userID))
			ownName := "a name of my own"
			_, err := repo.Update(t.Context(), rules[1].ID, userID,
				alerts.UpdateRuleRequest{Name: &ownName})
			require.NoError(t, err)
			kept := rulesOf(t, repo, userID)

			require.NoError(t, repo.SeedDefaults(t.Context(), userID))
			require.Equal(t, kept, rulesOf(t, repo, userID))
		})
	}
}

func TestRepository_ADefaultRuleThatIsThereCountsAsOffered(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	repo := alerts.NewRepository(db)
	require.NoError(t, repo.RestoreDefaults(t.Context(), userID))
	_, err := db.Exec(`
		DELETE FROM alert_rule_seeds WHERE user_id = $1`, userID)
	require.NoError(t, err)

	require.NoError(t, repo.SeedDefaults(t.Context(), userID))
	requireDefaultRules(t, repo, userID)
	rules := rulesOf(t, repo, userID)
	require.NoError(t, repo.Delete(t.Context(), rules[0].ID, userID))
	require.NoError(t, repo.SeedDefaults(t.Context(), userID))
	require.Equal(t, rules[1:], rulesOf(t, repo, userID))
}

func TestRepository_ANewDefaultRuleIsAddedOnce(t *testing.T) {
	db := newDatabase(t)
	repo := alerts.NewRepository(db)
	for name, add := range waysToAddDefaults() {
		t.Run("first by "+name, func(t *testing.T) {
			userID := addUser(t, db)
			require.NoError(t, repo.SeedDefaults(t.Context(), userID))
			_, err := db.Exec(`
				WITH new AS (
					DELETE FROM alert_rule_seeds
					 WHERE user_id = $1 AND name = $2
				)
				DELETE FROM alert_rules WHERE user_id = $1 AND name = $2`,
				userID, alerts.Defaults()[0].Name)
			require.NoError(t, err)

			require.NoError(t, add(repo, t.Context(), userID))
			requireDefaultRules(t, repo, userID)
			require.NoError(t, repo.SeedDefaults(t.Context(), userID))
			requireDefaultRules(t, repo, userID)
		})
	}
}

func atOnce[T any](
	t *testing.T,
	db *sqlx.DB,
	lock string,
	first, second func() T,
) []T {
	t.Helper()
	release := testdb.HoldLock(t, db, lock)
	answers := make(chan T, 2)
	go func() { answers <- first() }()
	go func() { answers <- second() }()
	testdb.RequireWaiting(t, db, 2)
	release()
	return []T{<-answers, <-answers}
}

func TestRepository_TwoAtOnceAddEachDefaultRuleOnce(t *testing.T) {
	db := newDatabase(t)
	repo := alerts.NewRepository(db)
	for first, addFirst := range waysToAddDefaults() {
		for second, addSecond := range waysToAddDefaults() {
			t.Run(first+" and "+second, func(t *testing.T) {
				userID := addUser(t, db)
				require.Equal(t, []error{nil, nil}, atOnce(t, db,
					`SELECT FROM users FOR UPDATE`,
					func() error {
						return addFirst(repo, t.Context(), userID)
					},
					func() error {
						return addSecond(repo, t.Context(), userID)
					}))
				requireDefaultRules(t, repo, userID)
			})
		}
	}
}

func TestHandler_RestoresTheDefaultRulesOnRequest(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	repo := alerts.NewRepository(db)
	api := newAPIOn(repo, userID)
	require.NoError(t, repo.SeedDefaults(t.Context(), userID))
	for _, r := range rulesOf(t, repo, userID)[:2] {
		require.NoError(t, repo.Delete(t.Context(), r.ID, userID))
	}

	for range 2 {
		w := send(t, api, http.MethodPost, defaultsPath, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		require.Len(t, dataOf[[]any](t, w), len(alerts.Defaults()))
		requireDefaultRules(t, repo, userID)
	}
}

func TestHandler_AddsNoDefaultRuleIfTheyDoNotAllFit(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	addRules(t, db, userID, maxRules-len(alerts.Defaults())+1)
	repo := alerts.NewRepository(db)
	before := rulesOf(t, repo, userID)

	w := send(t, newAPIOn(repo, userID), http.MethodPost, defaultsPath, nil)
	require.Equal(t, http.StatusConflict, w.Code)
	require.Contains(t, w.Body.String(), "RULE_LIMIT_REACHED")
	require.ErrorIs(t,
		repo.SeedDefaults(t.Context(), userID), alerts.ErrRuleLimit)
	require.Equal(t, before, rulesOf(t, repo, userID))

	require.NoError(t, repo.Delete(t.Context(), before[0].ID, userID))
	require.NoError(t, repo.SeedDefaults(t.Context(), userID))
	require.Len(t, rulesOf(t, repo, userID), maxRules)
}

func TestHandler_AChangeWritesOnlyTheFieldThatWasSent(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	addRules(t, db, userID, 1)
	repo := alerts.NewRepository(db)
	api := newAPIOn(repo, userID)
	listed := func() map[string]any {
		rules := dataOf[[]map[string]any](
			t, send(t, api, http.MethodGet, rulesPath, nil))
		require.Len(t, rules, 1)
		return rules[0]
	}
	want, stored := listed(), rulesOf(t, repo, userID)[0]

	for _, change := range []map[string]any{
		{"name": "another name"},
		{"enabled": false},
		{"predicate": `event.cveID == "CVE-2026-0001"`},
		{"cooldown_sec": 60.0},
		{"enabled": true},
	} {
		changed := dataOf[map[string]any](t,
			send(t, api, http.MethodPatch, rulesPath+"/"+stored.ID, change))
		require.Equal(t, changed, listed())
		maps.Copy(want, change)
		want["updated_at"] = changed["updated_at"]
		require.Equal(t, want, changed)

		lastChange := stored.UpdatedAt
		stored = rulesOf(t, repo, userID)[0]
		require.True(t, stored.UpdatedAt.After(lastChange), change)
	}
}

func TestHandler_TwoChangesToOneRuleBothCount(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	addRules(t, db, userID, 1)
	repo := alerts.NewRepository(db)
	want := rulesOf(t, repo, userID)[0]
	api := newAPIOn(repo, userID)
	change := func(field string, value any) func() int {
		return func() int {
			return send(t, api, http.MethodPatch, rulesPath+"/"+want.ID,
				map[string]any{field: value}).Code
		}
	}

	require.Equal(t, []int{http.StatusOK, http.StatusOK},
		atOnce(t, db, `SELECT FROM alert_rules FOR UPDATE`,
			change("enabled", false), change("cooldown_sec", 60)))
	changed := rulesOf(t, repo, userID)
	want.Enabled, want.CooldownSec = false, 60
	want.UpdatedAt = changed[0].UpdatedAt
	require.Equal(t, []alerts.Rule{want}, changed)
}

func TestRepository_TheEngineGetsOnlyRulesThatAreEnabled(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	addRules(t, db, userID, 2)
	repo := alerts.NewRepository(db)
	rules := rulesOf(t, repo, userID)
	isEnabled := false
	_, err := repo.Update(t.Context(), rules[0].ID, userID,
		alerts.UpdateRuleRequest{Enabled: &isEnabled})
	require.NoError(t, err)

	loaded, err := repo.ListAll(t.Context())
	require.NoError(t, err)
	require.Len(t, loaded, maxRules+1)
	require.Contains(t, loaded, rules[1])
}

func TestHandler_NobodyReachesARuleOfSomebodyElse(t *testing.T) {
	db := newDatabase(t)
	owner := addUser(t, db)
	addRules(t, db, owner, 1)
	repo := alerts.NewRepository(db)
	rules := rulesOf(t, repo, owner)

	stranger := newAPIOn(repo, addUser(t, db))
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		w := send(t, stranger, method, rulesPath+"/"+rules[0].ID,
			map[string]any{"enabled": false})
		require.Equal(t, http.StatusNotFound, w.Code, method)
	}
	require.Equal(t, rules, rulesOf(t, repo, owner))

	w := send(t, newAPIOn(repo, owner), http.MethodDelete,
		rulesPath+"/"+rules[0].ID, nil)
	require.Equal(t, http.StatusNoContent, w.Code)
	require.Empty(t, rulesOf(t, repo, owner))
}

func TestHandler_StoresANewRuleAsItIsSent(t *testing.T) {
	db := newDatabase(t)
	repo := alerts.NewRepository(db)
	for predicate, isEnabled := range map[string]bool{
		"event.CVSS >= 9.0": true, "event.InKEV": false,
	} {
		api := newAPIOn(repo, addUser(t, db))
		sent := map[string]any{
			"name": "bad ones", "topic": "cve_new", "predicate": predicate,
			"cooldown_sec": 60.0, "enabled": isEnabled,
		}
		w := send(t, api, http.MethodPost, rulesPath, sent)
		require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
		stored := dataOf[map[string]any](t, w)
		require.Subset(t, stored, sent)
		require.NoError(t, uuid.Validate(fmt.Sprint(stored["id"])))
		for _, field := range []string{"created_at", "updated_at"} {
			at, err := time.Parse(time.RFC3339, fmt.Sprint(stored[field]))
			require.NoError(t, err)
			require.WithinDuration(t, time.Now(), at, time.Hour, field)
		}
		require.Equal(t, []map[string]any{stored}, dataOf[[]map[string]any](
			t, send(t, api, http.MethodGet, rulesPath, nil)))
	}
}

func TestHandler_RejectsPredicatesThatCannotWork(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	addRules(t, db, userID, 1)
	repo := alerts.NewRepository(db)
	api := newAPIOn(repo, userID)
	stored := rulesOf(t, repo, userID)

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
					rulesPath+"/"+stored[0].ID,
					map[string]any{"predicate": predicate}).Code)
			require.Equal(t, stored, rulesOf(t, repo, userID))
		})
	}
}

type acceptsRules struct{ alerts.Repository }

func (acceptsRules) Create(context.Context, *alerts.Rule) error { return nil }

func TestHandler_AcceptsRulesOnlyForTopicsThatAreSent(t *testing.T) {
	api := newAPIOn(acceptsRules{}, "")
	statusFor := func(topic events.Topic) int {
		return send(t, api, http.MethodPost, rulesPath,
			map[string]any{"name": "x", "topic": topic}).Code
	}
	for _, topic := range events.AllTopics() {
		require.Equal(t, http.StatusCreated, statusFor(topic), topic)
	}
	for _, topic := range []events.Topic{
		"", "no_such_topic", "cve_updated", "epss", "collector_state",
	} {
		require.Equal(t, http.StatusBadRequest, statusFor(topic), topic)
	}
}

func TestHandler_SaysWhichFieldBreaksTheRules(t *testing.T) {
	const post, patch = http.MethodPost, http.MethodPatch
	api := newAPIOn(nil, "")
	long := strings.Repeat("x", 2049)
	itsPath := rulesPath + "/" + uuid.NewString()
	for _, tc := range []struct {
		method, path, field string
		value               any
		problem             string
	}{
		{post, rulesPath, "name", "", "is required"},
		{post, rulesPath, "name", long, "must be at most 200"},
		{post, rulesPath, "topic", "", "is required"},
		{post, rulesPath, "topic", long, "must be at most 64"},
		{post, rulesPath, "predicate", long, "must be at most 2048"},
		{post, rulesPath, "cooldown_sec", -1, "must be at least 0"},
		{post, rulesPath, "cooldown_sec", 86401, "must be at most 86400"},
		{patch, itsPath, "name", "", "must be at least 1"},
		{patch, itsPath, "name", long, "must be at most 200"},
		{patch, itsPath, "predicate", long, "must be at most 2048"},
		{patch, itsPath, "cooldown_sec", -1, "must be at least 0"},
		{patch, itsPath, "cooldown_sec", 86401, "must be at most 86400"},
	} {
		fields := map[string]any{"name": "x", "topic": "earthquake"}
		fields[tc.field] = tc.value
		w := send(t, api, tc.method, tc.path, fields)
		require.Equal(t, http.StatusBadRequest, w.Code, tc)
		require.Contains(t, w.Body.String(),
			`"message":"`+tc.field+" "+tc.problem)

		w = httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest(
			tc.method, tc.path, strings.NewReader("{")))
		require.Equal(t, http.StatusBadRequest, w.Code, tc.path)
		require.Contains(t, w.Body.String(), "invalid request body")
	}
}

func TestHandler_ADatabaseThatFailsIsNotTheFaultOfTheClient(t *testing.T) {
	db := testdb.New(t)
	api := newAPIOn(alerts.NewRepository(db), uuid.NewString())
	require.NoError(t, db.Close())
	itsPath := rulesPath + "/" + uuid.NewString()
	for _, route := range []struct{ method, path string }{
		{http.MethodGet, rulesPath},
		{http.MethodPost, rulesPath},
		{http.MethodPost, defaultsPath},
		{http.MethodPatch, itsPath},
		{http.MethodDelete, itsPath},
		{http.MethodGet, historyPath},
	} {
		w := send(t, api, route.method, route.path,
			map[string]any{"name": "x", "topic": "earthquake"})
		require.Equal(t, http.StatusInternalServerError, w.Code, route)
		require.Contains(t, w.Body.String(), `"INTERNAL_ERROR"`, route)
		require.NotContains(t, w.Body.String(), "closed", route)
	}
}

func TestHandler_AnIDThatIsNoUUIDIsNotFound(t *testing.T) {
	api := newAPIOn(nil, "")
	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		w := send(t, api, method, rulesPath+"/1", map[string]any{"name": "x"})
		require.Equal(t, http.StatusNotFound, w.Code, method)
		require.Contains(t, w.Body.String(), "rule not found")
	}
}

func TestHandler_LimitsTheNumberOfRulesPerUser(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	repo := alerts.NewRepository(db)
	api := newAPIOn(repo, userID)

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
	require.Len(t, rulesOf(t, repo, userID), maxRules)
}

func TestHandler_OnlyOneOfTwoRulesTakesTheLastPlace(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	addRules(t, db, userID, maxRules-1)
	repo := alerts.NewRepository(db)
	api := newAPIOn(repo, userID)
	create := func() int {
		return send(t, api, http.MethodPost, rulesPath, map[string]any{
			"name": "the last one", "topic": "kev_added",
		}).Code
	}

	require.ElementsMatch(t, []int{http.StatusCreated, http.StatusConflict},
		atOnce(t, db, `SELECT FROM users FOR UPDATE`, create, create))
	require.Len(t, rulesOf(t, repo, userID), maxRules)
}

type measuresHistory struct {
	alerts.Repository
	limit int
}

func (m *measuresHistory) RecentHistory(
	_ context.Context,
	_ string,
	limit int,
) ([]alerts.HistoryRow, error) {
	m.limit = limit
	return nil, nil
}

func TestHandler_TheHistoryHasALimit(t *testing.T) {
	for query, limit := range map[string]int{
		"": 50, "?limit=all": 50, "?limit=0": 50, "?limit=1": 1,
		"?limit=500": 500, "?limit=501": 50,
	} {
		repo := &measuresHistory{}
		w := send(t,
			newAPIOn(repo, ""), http.MethodGet, historyPath+query, nil)
		require.Equal(t, http.StatusOK, w.Code)
		require.Equal(t, limit, repo.limit, query)
	}
}

func TestHandler_ListsTheAlertsThatFired(t *testing.T) {
	db := newDatabase(t)
	userID := addUser(t, db)
	repo := alerts.NewRepository(db)
	api := newAPIOn(repo, userID)
	history := func(query string) []map[string]any {
		w := send(t, api, http.MethodGet, historyPath+query, nil)
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		return dataOf[[]map[string]any](t, w)
	}
	require.Equal(t, []map[string]any{}, history(""))

	fired := rule(userID, events.TopicKEVAdded, "")
	fired.ID = ""
	require.NoError(t, repo.Create(t.Context(), &fired))
	firedAt := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	for _, row := range []alerts.HistoryRow{
		{FiredAt: firedAt.Add(-time.Hour), DeliveredTo: []string{}},
		{
			FiredAt:        firedAt,
			DeliveredTo:    []string{"mine"},
			DeliveryErrors: json.RawMessage(`{"other":"no answer"}`),
		},
	} {
		row.RuleID, row.UserID = fired.ID, userID
		row.Payload = json.RawMessage(`{"cveID":"CVE-2026-0001"}`)
		require.NoError(t, repo.RecordFire(t.Context(), row))
	}

	listed := history("")
	require.Len(t, listed, 2)
	require.Equal(t, listed[:1], history("?limit=1"))
	at, err := time.Parse(time.RFC3339, fmt.Sprint(listed[0]["fired_at"]))
	require.NoError(t, err)
	require.True(t, firedAt.Equal(at), at)
	for _, row := range listed {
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
	}, listed)
}
